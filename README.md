\# AegisSOC



\## AI-Assisted Security Operations and Vulnerability Management Platform



Developed by Muhammad Osama Ramay



AegisSOC is a defensive cybersecurity research platform integrating threat detection, vulnerability intelligence, AI-assisted investigation, authorised tool execution, security assessment and remediation verification.



The platform demonstrates practical applications of Security Operations, DevSecOps, Agentic AI, Cloud Security and Vulnerability Management.



\## Core Capabilities



\- Security event ingestion and normalisation

\- Rule-based threat detection

\- MITRE ATT\&CK classification

\- Vulnerability intelligence and risk prioritisation

\- Security incident lifecycle management

\- AI-assisted incident investigation

\- LangGraph workflow orchestration

\- Model Context Protocol (MCP) integration

\- Human-reviewed remediation workflows

\- Automated remediation verification

\- Static Application Security Testing (SAST)

\- Software Composition Analysis (SCA)

\- Container vulnerability assessment

\- Terraform infrastructure security scanning

\- Automated CI security quality gates

\- Interactive security operations dashboard



\## System Architecture



```mermaid

flowchart TD

&#x20;   A\[Security Events] --> B\[Ingestion and Validation]

&#x20;   B --> C\[Threat Detection]

&#x20;   C --> D\[Incident Management]

&#x20;   D --> E\[AI Investigation]



&#x20;   F\[Security Assets] --> G\[Authorised MCP Tools]

&#x20;   G --> H\[Security Scanners]

&#x20;   H --> I\[Vulnerability Intelligence]

&#x20;   I --> J\[Risk Prioritisation]



&#x20;   E --> K\[Human Review]

&#x20;   J --> K

&#x20;   K --> L\[Remediation]

&#x20;   L --> M\[Security Verification]



&#x20;   D --> N\[Streamlit Dashboard]

&#x20;   H --> N

&#x20;   M --> N

```



\## Technology Stack



| Technology | Purpose |

|---|---|

| Python | Core security engineering |

| LangGraph | Security workflow orchestration |

| MCP | Authorised tool communication |

| Ollama | Local AI inference |

| Trivy | Dependency, container and IaC scanning |

| Bandit | Python static security analysis |

| Semgrep | Pattern-based source code analysis |

| MITRE ATT\&CK | Threat classification |

| NVD | Vulnerability intelligence |

| EPSS | Exploitation probability intelligence |

| CISA KEV | Known exploited vulnerability intelligence |

| SQLite | Incident and remediation storage |

| Terraform | Infrastructure as Code laboratory |

| Streamlit | Security operations dashboard |

| Docker | Containerised deployment |

| GitHub Actions | Continuous security validation |

| Pytest | Automated regression testing |



\## AI Security and MCP Integration



AegisSOC exposes six authorised security tools:



| Tool | Capability |

|---|---|

| lookup\_vulnerability | Retrieve vulnerability intelligence |

| get\_security\_incidents | Retrieve registered incidents |

| get\_incident\_evidence | Collect incident evidence |

| scan\_authorised\_asset | Assess authorised software dependencies |

| scan\_source\_security | Perform static source code analysis |

| scan\_cloud\_security | Assess authorised Terraform configurations |



The AI agent selects tools through natural-language requests.



Tool selections and arguments are independently validated before execution.



\### Example Authorised Requests



\- Perform a cloud security assessment of cloud\_hardened.

\- Perform a SAST assessment of aegissoc\_source.

\- Scan vulnerable\_fixture for dependency vulnerabilities.



\### Security Guardrails



\- Explicit tool allowlisting

\- Authorised asset restrictions

\- Argument validation

\- User request and asset alignment

\- Unauthorised path rejection

\- Cloud deployment restrictions

\- Human review requirements

\- No unrestricted AI shell execution



These controls reduce the risks associated with AI-generated tool decisions but do not constitute comprehensive prompt-injection protection.



\## Security Assessment Results



\### Container Security



An original Docker image was assessed using Trivy, hardened through operating system package upgrades and subsequently reassessed.



| Severity | Before | After |

|---|---:|---:|

| Critical | 0 | 0 |

| High | 54 | 47 |

| Medium | 87 | 69 |

| Low | 90 | 73 |

| Unknown | 12 | 12 |

| Total | 243 | 201 |



Results:



\- 17.28% net reduction in vulnerability occurrences

\- Seven targeted fixable high-severity findings removed

\- Zero remaining fixable high or critical findings in the assessed hardened image

\- Non-root execution preserved

\- Automated regression tests passed



Residual vulnerabilities require continued risk assessment and monitoring.



\### Cloud Infrastructure Security



Intentionally vulnerable and hardened AWS Terraform configurations were assessed using Trivy.



| Severity | Before | After |

|---|---:|---:|

| Critical | 1 | 0 |

| High | 8 | 0 |

| Medium | 1 | 0 |

| Low | 3 | 0 |

| Total | 13 | 0 |



Results:



\- 100% reduction in reported laboratory misconfigurations

\- Nine blocking findings reduced to zero

\- 82 security checks passed against the hardened configuration

\- No live cloud infrastructure deployed



These results apply to the tested laboratory configurations and scanner rules.



\### Static Application Security Testing



AegisSOC integrates Bandit and Semgrep security assessments.



The platform supports:



\- Structured findings

\- Severity normalisation

\- Unified assessment reports

\- Dashboard-based inspection

\- CI security quality gates



\## Security Operations Dashboard



The Streamlit interface provides eleven operational sections covering:



\- Security overview

\- Incident management

\- Vulnerability intelligence

\- Source code security

\- Container security

\- Cloud security

\- AI-assisted investigation

\- Security tool execution

\- Remediation management

\- Remediation verification

\- System architecture



\## DevSecOps Pipeline



The GitHub Actions workflow defines four validation jobs:



1\. Python validation and regression testing

2\. Static application security testing

3\. Docker and container security validation

4\. Cloud infrastructure security validation



Security policies include:



\- Blocking high-severity SAST findings

\- Blocking fixable high and critical container vulnerabilities

\- Blocking high and critical Terraform misconfigurations

\- Cloud scan coverage validation

\- Positive detection controls using insecure laboratory configurations

\- Structured security report export



Remote GitHub Actions execution must be verified after publication.



\## Installation



\### Prerequisites



\- Docker and Docker Compose

\- Git

\- Ollama for AI-assisted capabilities

\- Trivy for host-based security scanning

\- Python 3.12 for local development



\### Start Ollama



```bash

ollama pull qwen2.5:3b

```



Ensure the Ollama service is running.



\### Start AegisSOC



```bash

docker compose up -d --build

```



Open the dashboard:



http://localhost:8501



\### Verify Container Health



```bash

docker compose ps

```



\### Execute Automated Tests



```bash

docker compose exec aegissoc python -m pytest -q -p no:cacheprovider

```



\## Local Development



Create a Python virtual environment:



```bash

python -m venv .venv

```



Activate the environment on Windows:



```powershell

.\\.venv\\Scripts\\Activate.ps1

```



Install dependencies:



```bash

python -m pip install -r requirements.txt

```



Execute regression tests:



```bash

python -m pytest -q

```



Start the dashboard:



```bash

python -m streamlit run dashboard.py

```



\## Automated Testing



The project achieved 119 passing automated regression tests on Windows and Docker during development.



Test coverage includes:



\- Threat detection

\- Security guardrails

\- MCP configuration

\- Source code security

\- Unified SAST assessment

\- Vulnerability scanning

\- Container security

\- Cloud security

\- Remediation comparison

\- Authorised tool selection



\## Repository Structure



```text

AegisSOC/

├── .github/

│   └── workflows/

├── aegis/

├── samples/

│   ├── cloud\_lab/

│   │   ├── vulnerable/

│   │   └── hardened/

│   ├── remediation\_lab/

│   ├── vulnerable\_app/

│   └── security\_events.json

├── tests/

├── dashboard.py

├── Dockerfile

├── compose.yaml

├── requirements.txt

└── README.md

```



\## Security Limitations



AegisSOC is a cybersecurity research and educational platform.



Current limitations include:



\- Rule-based detection cannot identify every attack.

\- AI-generated assessments may contain incorrect conclusions.

\- Human review remains necessary.

\- Tool validation does not provide comprehensive prompt-injection protection.

\- Vulnerability intelligence depends on external data availability.

\- Container assessments may become outdated after image rebuilds.

\- Imported scanner reports require additional integrity validation.

\- Terraform scanning does not assess live cloud infrastructure.

\- Zero scanner findings do not establish complete security.

\- Local dashboard deployment is not designed for unrestricted internet exposure.

\- Production readiness and enterprise-scale performance have not been established.



\## Responsible Use



This project is intended for authorised defensive security assessment, research and education.



The vulnerable application and Terraform configurations are intentionally insecure laboratory fixtures.



Do not deploy these fixtures into production environments or install the intentionally vulnerable dependencies.



Do not execute Terraform deployment commands against the laboratory configurations.



\## Author



Muhammad Osama Ramay



BSc Electrical Engineering



MSc Cybersecurity and Digital Forensics — In Progress  

University of Huddersfield



Professional interests:



\- Security Operations

\- Blue Team Security

\- Security Engineering

\- Agentic AI Security

\- Vulnerability Management

\- Cloud Security

\- DevSecOps

\- Digital Forensics

