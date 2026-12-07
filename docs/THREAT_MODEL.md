\# AegisSOC - STRIDE Threat Model



\## 1. Scope



This threat model evaluates the security architecture

of AegisSOC, including its AI agent, MCP tools,

security scanners, dashboard, remediation workflows,

persistent storage and CI infrastructure.



The assessment is based on the current laboratory

implementation.



\## 2. Protected Assets



| Asset | Security Importance |

|---|---|

| Security incident records | High |

| Vulnerability assessment reports | High |

| Remediation approval records | High |

| AI tool execution controls | Critical |

| Application source code | High |

| Container images | High |

| Scanner configuration | High |

| Vulnerability intelligence | Medium |

| CI security reports | High |



\## 3. Trust Boundaries



```mermaid

flowchart TD



&#x20;   A\[Untrusted User Input] --> B\[Dashboard]

&#x20;   B --> C\[Policy Validation]

&#x20;   C --> D\[Ollama AI Model]

&#x20;   D --> E\[Tool Validation]

&#x20;   E --> F\[MCP Server]

&#x20;   F --> G\[Security Scanners]

&#x20;   G --> H\[Security Reports]

&#x20;   H --> I\[Human Review]



&#x20;   F --> J\[Incident Database]

&#x20;   F --> K\[External Intelligence APIs]



&#x20;   I --> L\[Approved Laboratory Remediation]

```



All data crossing a trust boundary should be

considered potentially untrusted.



\## 4. STRIDE Threat Assessment



\### Spoofing



| Threat | Existing Control | Residual Risk |

|---|---|---|

| Impersonation of an analyst | Localhost deployment | High |

| Fake remediation reviewer | Recorded reviewer identity | High |

| Forged security intelligence | HTTPS transport | Medium |

| Malicious tool identity | Explicit tool allowlist | Medium |



Recommended improvements:



\- Implement authenticated user identities.

\- Introduce role-based access control.

\- Authenticate remediation reviewers.

\- Verify external service identities.



\### Tampering



| Threat | Existing Control | Residual Risk |

|---|---|---|

| Modified scanner reports | Basic report validation | High |

| Altered incident evidence | SQLite persistence and audit history | High |

| Manipulated AI tool arguments | Argument validation | Medium |

| Unauthorised file modifications | Restricted remediation targets | Medium |

| Compromised dependencies | Dependency and security scanning | High |



Recommended improvements:



\- Cryptographically sign assessment reports.

\- Introduce file integrity verification.

\- Implement tamper-evident audit records.

\- Pin external dependencies to verified versions.

\- Validate scanner report provenance.



\### Repudiation



| Threat | Existing Control | Residual Risk |

|---|---|---|

| Denial of remediation approval | Approval history | High |

| Denial of incident modification | Incident audit history | Medium |

| Denial of tool execution | Structured execution response | Medium |



Recommended improvements:



\- Introduce authenticated audit identities.

\- Persist tool execution records.

\- Implement append-only security logs.

\- Protect audit records against modification.



\### Information Disclosure



| Threat | Existing Control | Residual Risk |

|---|---|---|

| Exposure of incident evidence | Local dashboard deployment | High |

| Exposure of confidential AI inputs | Local Ollama inference | Medium |

| Exposure of host files | Authorised assessment targets | Medium |

| Accidental credential disclosure | Environment file exclusions | Medium |



Recommended improvements:



\- Introduce secret detection.

\- Redact sensitive incident information.

\- Implement access-controlled reports.

\- Encrypt sensitive persistent data.

\- Review information sent to external APIs.



\### Denial of Service



| Threat | Existing Control | Residual Risk |

|---|---|---|

| Excessive scanner execution | Scanner timeouts | Medium |

| Excessive AI requests | Request length restrictions and timeouts | Medium |

| Large or malformed reports | Basic structural validation | High |

| External intelligence service outage | Error handling | Medium |

| Resource exhaustion | Container isolation | Medium |



Recommended improvements:



\- Implement request rate limiting.

\- Limit concurrent security assessments.

\- Define report size restrictions.

\- Configure container resource limits.

\- Introduce workload monitoring.



\### Elevation of Privilege



| Threat | Existing Control | Residual Risk |

|---|---|---|

| Unauthorised AI tool execution | Tool allowlisting | Medium |

| Cloud infrastructure deployment | No deployment tool and intent restrictions | Low |

| Arbitrary shell execution | No unrestricted shell tool | Low |

| Container privilege escalation | Non-root user and dropped capabilities | Medium |

| Asset substitution | Request alignment validation | Medium |

| Unauthorised remediation | Approval requirements | High |



Recommended improvements:



\- Authenticate and authorise every sensitive operation.

\- Strengthen isolation of scanner processes.

\- Implement capability-based tool permissions.

\- Bind remediation approval to the exact authorised change.

\- Introduce stronger AI policy enforcement.



\## 5. AI-Specific Threats



| Threat | Existing Mitigation | Remaining Limitation |

|---|---|---|

| Direct prompt injection | Intent and tool validation | Pattern-based restrictions |

| Indirect prompt injection | Structured evidence processing | Incomplete content isolation |

| Hallucinated findings | Evidence reference validation | Limited semantic verification |

| Tool argument manipulation | Argument schema restrictions | Limited adversarial evaluation |

| Asset substitution | Explicit request alignment | Natural-language ambiguity |

| Excessive agency | Restricted MCP capabilities | No formal security assurance |



The AI model is not considered a trusted security

decision-maker.



Security-sensitive tool decisions are validated outside

the language model.



\## 6. Software Supply Chain Threats



The platform depends on external Python packages,

container images, scanner rules, vulnerability

databases and GitHub Actions.



Potential risks include:



\- Compromised Python packages.

\- Malicious container image updates.

\- Compromised CI actions.

\- Modified scanner rules.

\- Inaccurate vulnerability intelligence.

\- Dependency version drift.



Existing controls include dependency checks,

vulnerability assessments, regression testing,

selected image digest pinning and CI security gates.



Further supply chain hardening is required.



\## 7. Prioritised Security Risk Register



| ID | Risk | Priority | Status |

|---|---|---|---|

| R01 | Missing authenticated access control | High | Open |

| R02 | Unverified scanner report integrity | High | Open |

| R03 | Prompt injection and AI manipulation | High | Partially mitigated |

| R04 | Unauthenticated remediation approval | High | Open |

| R05 | Residual container vulnerabilities | High | Monitoring required |

| R06 | Software supply chain compromise | High | Partially mitigated |

| R07 | Resource exhaustion | Medium | Partially mitigated |

| R08 | External intelligence unavailability | Medium | Partially mitigated |

| R09 | Incomplete security assessment coverage | High | Partially mitigated |

| R10 | Sensitive security data disclosure | High | Partially mitigated |



Risk priorities are qualitative engineering estimates,

not independently validated risk scores.



\## 8. Security Design Decisions



AegisSOC implements the following defensive principles:



\- Least privilege.

\- Defence in depth.

\- Explicit tool authorisation.

\- Restricted scanning targets.

\- Human-reviewed remediation.

\- Structured security evidence.

\- Separation of AI decisions from tool execution.

\- Transparent reporting of residual risks.



\## 9. Residual Risk Statement



The current implementation demonstrates defensive

security engineering controls in a laboratory

environment.



The implemented controls reduce several identified

risks but do not eliminate them.



AegisSOC must not be treated as a production-ready

security operations platform without additional

authentication, isolation, adversarial testing,

security auditing and operational validation.

