"""
AgentGate — Reporter Module
Handles report submission, review, and insider threat detection.
"""
import os
import json
import pymysql
from datetime import datetime, timedelta
from dashboard.auth import get_db_connection

from .auth import get_db_connection

# ── Constants ──────────────────────────────────────────────────────────────
MAX_REPORTS_PER_HOUR = 5
MAX_REPORTS_PER_DAY = 20
BOGUS_THRESHOLD_FLAG = 3
BOGUS_THRESHOLD_LOCKOUT = 5
FLOOD_WINDOW_MINUTES = 60
LOCKOUT_MINUTES = 15
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB
ALLOWED_MIME_TYPES = ['image/png', 'image/jpeg', 'image/gif', 'application/pdf', 'text/plain']


# ── Report Submission ─────────────────────────────────────────────────────

def submit_report(username, report_type, content, file_path=None):
    """
    Submit a report. Returns (success, message, report_id).
    """
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed", None
    
    try:
        cursor = conn.cursor()
        
        # ── Rate limit check ──
        cursor.execute(
            """
            SELECT COUNT(*) FROM reporter_reports 
            WHERE reporter_username = %s 
            AND created_at > DATE_SUB(NOW(), INTERVAL 1 HOUR)
            """,
            (username,)
        )
        hour_count = cursor.fetchone()[0]
        
        if hour_count >= MAX_REPORTS_PER_HOUR:
            conn.close()
            return False, f"Rate limit exceeded. Max {MAX_REPORTS_PER_HOUR} reports per hour.", None
        
        cursor.execute(
            """
            SELECT COUNT(*) FROM reporter_reports 
            WHERE reporter_username = %s 
            AND created_at > DATE_SUB(NOW(), INTERVAL 1 DAY)
            """,
            (username,)
        )
        day_count = cursor.fetchone()[0]
        
        if day_count >= MAX_REPORTS_PER_DAY:
            conn.close()
            return False, f"Daily limit exceeded. Max {MAX_REPORTS_PER_DAY} reports per day.", None
        
        # ── Insert report ──
        cursor.execute(
            """
            INSERT INTO reporter_reports 
            (reporter_username, report_type, content, status) 
            VALUES (%s, %s, %s, 'PENDING')
            """,
            (username, report_type, content)
        )
        report_id = cursor.lastrowid
        
        # ── Insert file if provided ──
        if file_path:
            cursor.execute(
                """
                INSERT INTO report_files 
                (report_id, original_filename, stored_path, file_size, mime_type, scan_status) 
                VALUES (%s, %s, %s, %s, %s, 'PENDING')
                """,
                (report_id, os.path.basename(file_path), file_path, 0, 'application/octet-stream')
            )
        
        conn.commit()
        conn.close()
        
        return True, f"Report #{report_id} submitted successfully", report_id
        
    except Exception as e:
        conn.close()
        return False, f"Database error: {e}", None


# ── Report Review ─────────────────────────────────────────────────────────

def get_pending_reports(reviewer_username, reviewer_role):
    """
    Get pending reports. Junior analysts see only assigned reports.
    """
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        
        if reviewer_role in ['super_admin', 'senior_analyst']:
            # See all reports
            cursor.execute(
                """
                SELECT r.*, 
                       (SELECT COUNT(*) FROM report_files f WHERE f.report_id = r.id) as file_count
                FROM reporter_reports r
                WHERE r.status = 'PENDING'
                ORDER BY r.created_at DESC
                """
            )
        else:
            # See only assigned reports
            cursor.execute(
                """
                SELECT r.*, 
                       (SELECT COUNT(*) FROM report_files f WHERE f.report_id = r.id) as file_count
                FROM reporter_reports r
                WHERE r.status = 'PENDING'
                AND (r.assigned_to = %s OR r.assigned_to IS NULL)
                ORDER BY r.created_at DESC
                """,
                (reviewer_username,)
            )
        
        reports = cursor.fetchall()
        conn.close()
        return reports
        
    except Exception as e:
        conn.close()
        print(f"[REPORT] Error getting pending reports: {e}")
        return []


def review_report(report_id, reviewer_username, reviewer_role, status, notes=None):
    """
    Review a report. Status must be LEGITIMATE, BOGUS, DUPLICATE, or ESCALATED.
    """
    if status not in ['LEGITIMATE', 'BOGUS', 'DUPLICATE', 'ESCALATED']:
        return False, "Invalid status"
    
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        cursor = conn.cursor()
        
        # ── Get report ──
        cursor.execute("SELECT * FROM reporter_reports WHERE id = %s", (report_id,))
        report = cursor.fetchone()
        
        if not report:
            conn.close()
            return False, "Report not found"
        
        if report[4] != 'PENDING':
            conn.close()
            return False, f"Report already reviewed (status: {report[4]})"
        
        # ── Update report ──
        cursor.execute(
            """
            UPDATE reporter_reports 
            SET status = %s, reviewed_by = %s, reviewed_at = NOW(), reviewer_notes = %s
            WHERE id = %s
            """,
            (status, reviewer_username, notes, report_id)
        )
        
        # ── If BOGUS: increment reporter's bogus count ──
        if status == 'BOGUS':
            reporter = report[1]  # reporter_username
            _increment_bogus_count(cursor, reporter)
        
        conn.commit()
        conn.close()
        
        # ── Audit ──
        try:
            from dashboard.auth import log_audit
            log_audit(
                username=reviewer_username,
                role=reviewer_role,
                action=f'REPORT_REVIEWED_{status}',
                target=f'report_{report_id}',
                details={'reporter': report[1], 'notes': notes},
                status='success'
            )
        except:
            pass
        
        return True, f"Report #{report_id} marked as {status}"
        
    except Exception as e:
        conn.close()
        return False, f"Database error: {e}"


# ── Insider Threat ────────────────────────────────────────────────────────

def _increment_bogus_count(cursor, username):
    """Increment bogus report count and check thresholds."""
    cursor.execute(
        "SELECT * FROM insider_threats WHERE username = %s",
        (username,)
    )
    existing = cursor.fetchone()
    
    if existing:
        new_count = existing[2] + 1  # bogus_report_count
        cursor.execute(
            """
            UPDATE insider_threats 
            SET bogus_report_count = %s, last_bogus_report = NOW()
            WHERE username = %s
            """,
            (new_count, username)
        )
    else:
        new_count = 1
        cursor.execute(
            """
            INSERT INTO insider_threats (username, bogus_report_count, last_bogus_report)
            VALUES (%s, 1, NOW())
            """,
            (username,)
        )
    
    # ── Check thresholds ──
    if new_count >= BOGUS_THRESHOLD_LOCKOUT:
        cursor.execute(
            """
            UPDATE insider_threats 
            SET flagged_at = NOW(), 
                locked_until = DATE_ADD(NOW(), INTERVAL %s MINUTE),
                risk_score = risk_score + 50
            WHERE username = %s
            """,
            (LOCKOUT_MINUTES, username)
        )
    elif new_count >= BOGUS_THRESHOLD_FLAG:
        cursor.execute(
            """
            UPDATE insider_threats 
            SET flagged_at = NOW(),
                risk_score = risk_score + 25
            WHERE username = %s
            """,
            (username,)
        )


def get_insider_threats():
    """Get all flagged insider threats."""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute(
            """
            SELECT * FROM insider_threats 
            WHERE flagged_at IS NOT NULL 
            ORDER BY risk_score DESC
            """
        )
        threats = cursor.fetchall()
        conn.close()
        return threats
    except Exception as e:
        conn.close()
        print(f"[INSIDER] Error: {e}")
        return []


# ── Announcements ─────────────────────────────────────────────────────────

def create_announcement(username, title, content, priority='INFO'):
    """Create a draft announcement."""
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed", None
    
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO announcements (title, content, priority, status, created_by)
            VALUES (%s, %s, %s, 'DRAFT', %s)
            """,
            (title, content, priority, username)
        )
        ann_id = cursor.lastrowid
        conn.commit()
        conn.close()
        
        return True, f"Announcement #{ann_id} created as draft", ann_id
    except Exception as e:
        conn.close()
        return False, f"Database error: {e}", None


def submit_for_approval(announcement_id, username):
    """Submit a draft for approval."""
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE announcements 
            SET status = 'PENDING_APPROVAL'
            WHERE id = %s AND status = 'DRAFT' AND created_by = %s
            """,
            (announcement_id, username)
        )
        conn.commit()
        conn.close()
        
        if cursor.rowcount == 0:
            return False, "Announcement not found or not in draft status"
        
        return True, "Submitted for approval"
    except Exception as e:
        conn.close()
        return False, f"Database error: {e}"


def approve_announcement(announcement_id, approver_username):
    """Approve and publish an announcement (Super Admin only)."""
    conn = get_db_connection()
    if not conn:
        return False, "Database connection failed"
    
    try:
        cursor = conn.cursor()
        cursor.execute(
            """
            UPDATE announcements 
            SET status = 'PUBLISHED', approved_by = %s, approved_at = NOW()
            WHERE id = %s AND status = 'PENDING_APPROVAL'
            """,
            (approver_username, announcement_id)
        )
        conn.commit()
        conn.close()
        
        if cursor.rowcount == 0:
            return False, "Announcement not found or not pending approval"
        
        return True, "Announcement published"
    except Exception as e:
        conn.close()
        return False, f"Database error: {e}"


def get_announcements(active_only=True):
    """Get announcements."""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        
        if active_only:
            cursor.execute(
                """
                SELECT * FROM announcements 
                WHERE status = 'PUBLISHED'
                AND (expires_at IS NULL OR expires_at > NOW())
                ORDER BY created_at DESC
                """
            )
        else:
            cursor.execute("SELECT * FROM announcements ORDER BY created_at DESC")
        
        announcements = cursor.fetchall()
        conn.close()
        return announcements
    except Exception as e:
        conn.close()
        print(f"[ANNOUNCEMENT] Error: {e}")
        return []


def get_pending_announcements():
    """Get announcements pending approval."""
    conn = get_db_connection()
    if not conn:
        return []
    
    try:
        cursor = conn.cursor(pymysql.cursors.DictCursor)
        cursor.execute(
            """
            SELECT * FROM announcements 
            WHERE status = 'PENDING_APPROVAL'
            ORDER BY created_at DESC
            """
        )
        announcements = cursor.fetchall()
        conn.close()
        return announcements
    except Exception as e:
        conn.close()
        return []