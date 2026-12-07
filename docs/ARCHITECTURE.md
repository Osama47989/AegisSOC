\# AegisSOC — System Architecture



\## 1. Architectural Overview



AegisSOC is a modular, AI-assisted security operations

and vulnerability management research platform.



The architecture separates security assessment,

intelligence enrichment, AI decision-making,

policy enforcement, remediation and presentation.



\## 2. High-Level Architecture



```mermaid

flowchart TD



&#x20;   A\[Security Events] --> B\[Ingestion and Validation]

&#x20;   B --> C\[Threat Detection]

&#x20;   C --> D\[Incident Management]



&#x20;   D --> E\[AI Investigation]

&#x20;   E --> F\[Human Review]



&#x20;   G\[User Security Request] --> H\[Intent Validation]

&#x20;   H --> I\[Ollama Tool Selection]

&#x20;   I --> J\[Argument and Policy Validation]

&#x20;   J --> K\[MCP Server]



&#x20;   K --> L\[Trivy]

&#x20;   K --> M\[Bandit]

&#x20;   K --> N\[Vulnerability Intelligence]

&#x20;   K --> D



&#x20;   L --> O\[Security Findings]

&#x20;   M --> O

&#x20;   N --> O



&#x20;   O --> P\[Risk Prioritisation]

&#x20;   P --> F



&#x20;   F --> Q\[Approved Laboratory Remediation]

&#x20;   Q --> R\[Remediation Verification]



&#x20;   D --> S\[Streamlit Dashboard]

&#x20;   O --> S

&#x20;   R --> S

```



\## 3. Architectural Layers



| Layer | Responsibility |

|---|---|

| Presentation | Streamlit security operations dashboard |

| Orchestration | LangGraph and security workflows |

| AI inference | Ollama local language model |

| Policy enforcement | Intent, tool and argument validation |

| Tool communication | Model Context Protocol |

| Security assessment | Trivy, Bandit and imported Semgrep reports |

| Intelligence | NVD, EPSS and CISA KEV |

| Persistence | SQLite and structured JSON reports |

| Infrastructure | Docker and Docker Compose |

| Continuous integration | GitHub Actions |



\## 4. Security Event Processing



Security events are ingested, validated and normalised

before being evaluated by deterministic detection rules.



Detection capabilities include:



\- Potential brute-force activity

\- Suspicious successful authentication

\- Reported malware activity

\- Reported privilege escalation



Detected events can be registered as security incidents

for investigation and lifecycle management.



\## 5. AI-Assisted Investigation



The investigation workflow provides the language model

with available incident evidence.



The model generates structured investigation output

containing:



\- Incident summary

\- Confirmed evidence

\- Investigation hypotheses

\- Recommended actions

\- Missing information

\- Recommended severity



Evidence references and response structure are validated.



Human review remains necessary because structural

validation cannot establish the factual correctness

of every AI-generated conclusion.



\## 6. MCP Tool Architecture



```mermaid

flowchart TD



&#x20;   A\[User Request] --> B\[Intent Validation]

&#x20;   B --> C\[Ollama]

&#x20;   C --> D\[Tool Selection]

&#x20;   D --> E\[Tool Allowlist]

&#x20;   E --> F\[Argument Validation]

&#x20;   F --> G\[Request Alignment]

&#x20;   G --> H\[MCP Server]

&#x20;   H --> I\[Authorised Tool Execution]

&#x20;   I --> J\[Structured Result]

&#x20;   J --> K\[Human Review]

```



\### Authorised Tools



| Tool | Responsibility |

|---|---|

| lookup\_vulnerability | CVE intelligence retrieval |

| get\_security\_incidents | Incident retrieval |

| get\_incident\_evidence | Incident evidence collection |

| scan\_authorised\_asset | Dependency vulnerability assessment |

| scan\_source\_security | Source code security assessment |

| scan\_cloud\_security | Terraform security assessment |



The language model does not receive unrestricted shell

execution or direct cloud deployment capabilities.



\## 7. Vulnerability Intelligence



AegisSOC combines multiple vulnerability intelligence

sources.



| Source | Intelligence |

|---|---|

| NVD | CVE information and CVSS scores |

| EPSS | Estimated exploitation probability |

| CISA KEV | Known exploited vulnerability status |

| Asset context | Exposure and asset criticality |



The platform uses a custom risk prioritisation model.



This model is intended for research and demonstration

rather than representing an independently validated

industry risk scoring standard.



\## 8. Security Assessment Architecture



| Assessment | Scanner | Execution Model |

|---|---|---|

| Dependency security | Trivy | Direct authorised scan |

| Python SAST | Bandit | Direct authorised scan |

| Pattern-based SAST | Semgrep | Imported local report and CI scan |

| Container security | Trivy | Imported image assessment |

| Terraform security | Trivy | Direct authorised scan |



Container assessments are executed outside the AI agent.



The platform does not expose the Docker daemon to the

language model or dashboard.



\## 9. Remediation Architecture



```mermaid

flowchart TD



&#x20;   A\[Vulnerability Findings] --> B\[Risk Assessment]

&#x20;   B --> C\[Remediation Ticket]

&#x20;   C --> D\[Human Approval]

&#x20;   D --> E\[Restricted Laboratory Change]

&#x20;   E --> F\[Security Reassessment]

&#x20;   F --> G\[Before and After Comparison]

&#x20;   G --> H\[Verification Report]

```



Remediation execution is restricted to supported

laboratory operations.



Approval records are stored for auditing purposes.



Reviewer authentication and enterprise-grade

authorisation are not currently implemented.



\## 10. Infrastructure Security



The application is deployed using Docker Compose.



Implemented infrastructure controls include:



\- Dedicated non-root container user

\- Dropped Linux capabilities

\- Disabled privilege escalation

\- Localhost-only dashboard port binding

\- Persistent security report storage

\- Persistent Trivy cache

\- Container health checks

\- Operating system package upgrades



The dashboard is intended for local laboratory use.



\## 11. DevSecOps Architecture



```mermaid

flowchart TD



&#x20;   A\[Git Push or Pull Request] --> B\[Python Validation]



&#x20;   B --> C\[SAST Validation]

&#x20;   B --> D\[Cloud Security Validation]



&#x20;   C --> E\[Docker Validation]



&#x20;   E --> F\[Container Vulnerability Assessment]

&#x20;   D --> G\[Cloud Quality Gate]

&#x20;   F --> H\[Container Quality Gate]



&#x20;   G --> I\[Security Report Artifacts]

&#x20;   H --> I

```



The CI configuration includes four validation jobs:



1\. Python validation

2\. SAST validation

3\. Docker and container security validation

4\. Cloud infrastructure security validation



The workflow is locally configured and validated.

Remote execution requires GitHub publication.



\## 12. Security Trust Boundaries



| Boundary | Security Consideration |

|---|---|

| User to dashboard | Untrusted user requests |

| Dashboard to AI model | Prompt manipulation |

| AI model to MCP tools | Unauthorised tool selection |

| MCP tools to scanners | Target and argument validation |

| Platform to external APIs | External data reliability |

| Scanner reports to platform | Report integrity and freshness |

| Remediation to local files | Authorisation and change control |

| CI to external dependencies | Software supply chain security |



\## 13. Architecture Design Principles



\- Separation of responsibilities

\- Least privilege

\- Defence in depth

\- Explicit tool authorisation

\- Restricted assessment targets

\- Human oversight

\- Structured security evidence

\- Reproducible security testing

\- Fail-closed validation where implemented

\- Transparent reporting of limitations



\## 14. Current Architectural Limitations



\- No enterprise identity and access management

\- No authenticated remediation approval system

\- No continuous production SIEM ingestion

\- No comprehensive prompt-injection defence

\- No live AWS infrastructure monitoring

\- No distributed security processing

\- No cryptographically verified scanner reports

\- No independently validated risk scoring model

\- Remote CI execution remains unverified

\- Production scalability has not been established



AegisSOC is a defensive cybersecurity research

platform and is not a production-ready SOC replacement.

