\# 🛡️ AgentGate — Autonomous SOC Agent



\*\*AgentGate\*\* is an AI-powered autonomous Security Operations Center (SOC) agent that detects, correlates, and enforces security policies in real-time. It ingests logs, detects threats using machine learning and LLM reasoning, maps attacks to MITRE ATT\&CK, and automatically enforces Zero-Trust policies — all through a modern web dashboard.



\---



\## 🚀 Features



| Feature | Description |

| :--- | :--- |

| \*\*🧠 AI Reasoning\*\* | Uses Groq Llama 3.3 70B to classify threats and generate reasoning traces |

| \*\*🔗 Multi-Vector Correlation\*\* | Detects coordinated attacks across multiple log sources (SSH, Nginx, network) |

| \*\*🛡️ Zero-Trust Enforcement\*\* | Dynamic IP blocking, JWT revocation, and micro-segmentation |

| \*\*🎯 MITRE ATT\&CK Mapping\*\* | Classifies threats using industry-standard TTPs |

| \*\*🕵️ Threat Intelligence\*\* | Cross-references IPs against AbuseIPDB (and mock feeds) |

| \*\*🍯 Deception Layer\*\* | Routes suspicious attackers to a honeypot for intelligence gathering |

| \*\*🔄 Self-Learning Feedback Loop\*\* | Validates incidents (TP/FP/FN) and retrains detection models |

| \*\*📱 Mobile Alerts\*\* | Sends critical alerts via Telegram |

| \*\*📊 Live Dashboard\*\* | Real-time incident feed, risk timeline, MITRE map, and threat intel |



\---



\## 📁 Architecture

AgentGate/

├── dashboard/

│ ├── app.py # Flask backend API

│ └── templates/ # Frontend HTML pages

├── src/

│ ├── event\_severity.py # Log parsing (SSH, Nginx, network)

│ ├── correlation\_engine.py # Multi-vector correlation

│ ├── risk\_bands.py # Risk scoring → enforcement mapping

│ ├── threat\_intel.py # AbuseIPDB integration

│ ├── llm\_reasoner.py # Groq Llama 3.3 reasoning

│ ├── honeypot\_router.py # Deception layer routing

│ ├── enforcement\_engine.py # Zero-Trust enforcement

│ ├── feedback\_loop.py # TP/FP/FN tracking and retraining

│ └── mobile\_alerts.py # Telegram alerts

├── frontend/

│ ├── css/ # Mercedes-AMG F1 inspired UI

│ ├── js/ # Dashboard JavaScript

│ └── pages/ # HTML pages (Incidents, MITRE, Feedback, etc.)

├── tests/ # Unit tests (30+ passing)

├── requirements.txt # Python dependencies

├── render.yaml # Render.com deployment configuration

└── README.md





\---



\## ⚡ Quick Start



\### Prerequisites

\- Python 3.10+

\- Groq API key (free tier available)

\- (Optional) Telegram bot token for alerts

\- (Optional) AbuseIPDB API key for threat intelligence



\### Installation



```bash

\# Clone the repository

git clone https://github.com/Seako13/AgentGate.git

cd AgentGate



\# Create and activate a virtual environment

python -m venv venv

source venv/bin/activate  # On Windows: venv\\Scripts\\activate



\# Install dependencies

pip install -r requirements.txt



\# Set up environment variables

cp .env.example .env

\# Edit .env with your API keys

