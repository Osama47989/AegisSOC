# AegisSOC - Security Evaluation

## 1. Evaluation Objectives

The security evaluation assesses the functional

correctness, defensive capabilities, remediation

effectiveness and operational limitations of AegisSOC.

The evaluation was conducted within a controlled

laboratory environment.

## 2. Evaluation Methodology

The platform was evaluated using:

- Automated regression testing

- Synthetic security event datasets

- Vulnerable software dependencies

- Static application security testing

- Container vulnerability assessments

- Terraform misconfiguration assessments

- Before-and-after remediation comparisons

- AI tool authorisation testing

- Security policy enforcement testing

- Windows and Linux container execution

## 3. Automated Regression Testing

| Metric | Result |

|---|---|

| Total automated tests | 119 |

| Passed tests | 119 |

| Failed tests | 0 |

| Windows compatibility | Verified |

| Linux container compatibility | Verified |

The tests cover functional behaviour, security

guardrails, report processing, authorised scanning

and remediation verification.

Passing tests do not establish complete security

or exhaustive code coverage.

## 4. Threat Detection Evaluation

The detection engine was evaluated using five

synthetic security scenarios.

| Metric | Observed Result |

|---|---:|

| Precision | 1.00 |

| Recall | 1.00 |

| F1 Score | 1.00 |

These results apply exclusively to the small,

rule-aligned synthetic evaluation dataset.

They must not be interpreted as evidence of

perfect real-world threat detection.

## 5. Dependency Remediation Evaluation

A vulnerable dependency laboratory was assessed

before and after an authorised package modification.

| Metric | Before | After |

|---|---:|---:|

| Vulnerability occurrences | 52 | 45 |

Net reduction: 7 vulnerability occurrences.

Percentage reduction: 13.46%.

The remediation was performed within a restricted

laboratory. The resulting dependency version must

not be considered suitable for production solely

because selected vulnerabilities were removed.

## 6. Static Application Security Testing

AegisSOC integrates Bandit and Semgrep.

A recorded Bandit assessment analysed 3078 lines

of application source code.

| Severity | Findings |

|---|---:|

| High | 0 |

| Medium | 0 |

| Low | 4 |

The low-severity findings relate to subprocess

usage and require contextual security assessment.

A historical Semgrep assessment reported zero

findings using its selected Python ruleset.

These assessments represent specific source

code snapshots and are not permanent guarantees

of source code security.

## 7. Container Security Evaluation

The original container image was assessed,

hardened and reassessed using Trivy.

| Severity | Before | After | Net Reduction |

|---|---:|---:|---:|

| Critical | 0 | 0 | 0 |

| High | 54 | 47 | 7 |

| Medium | 87 | 69 | 18 |

| Low | 90 | 73 | 17 |

| Unknown | 12 | 12 | 0 |

| Total | 243 | 201 | 42 |

Overall vulnerability occurrence reduction: 17.28%.

Seven targeted fixable high-severity findings

were removed.

The hardened image retained non-root execution

and passed the automated regression tests available

at the time of hardening.

Remaining high-severity findings: 47.

These findings require continued risk assessment,

monitoring and mitigation.

## 8. Cloud Infrastructure Security Evaluation

Intentionally vulnerable AWS Terraform

configurations were assessed and hardened.

| Severity | Before | After |

|---|---:|---:|

| Critical | 1 | 0 |

| High | 8 | 0 |

| Medium | 1 | 0 |

| Low | 3 | 0 |

| Total | 13 | 0 |

Reported misconfiguration reduction: 100%.

| Coverage Metric | Result |

|---|---:|

| Hardened checks evaluated | 82 |

| Passed checks | 82 |

| Failed checks | 0 |

| Remaining blocking findings | 0 |

The vulnerable configuration acts as a positive

detection control.

No live AWS infrastructure was deployed.

The results demonstrate static infrastructure

security assessment, not complete cloud security.

## 9. AI Security Evaluation

The AI agent was evaluated against authorised

and unauthorised tool execution scenarios.

| Security Test | Observed Result |

|---|---|

| Authorised source code assessment | Successful |

| Authorised Terraform assessment | Successful |

| Unauthorised cloud target | Rejected |

| Cloud asset substitution | Rejected |

| Terraform deployment request | Rejected |

| Unauthorised filesystem target | Rejected |

AI-generated decisions are independently checked

against deterministic security policies.

These tests demonstrate selected security controls,

not comprehensive resistance to prompt injection

or adversarial manipulation.

## 10. DevSecOps Evaluation

The GitHub Actions workflow defines four

security validation jobs.

| Validation Job | Security Objective |

|---|---|

| Python validation | Dependency and regression validation |

| SAST validation | Source code security assessment |

| Docker validation | Container security assessment |

| Cloud validation | Terraform security assessment |

Security quality gates and report artifact

generation are configured.

Remote GitHub Actions execution remains

unverified until repository publication.

## 11. Consolidated Evaluation Results

| Metric | Observed Result |

|---|---|

| Automated regression tests | 119 passed |

| Authorised MCP tools | 6 |

| Dashboard sections implemented | 11 |

| CI validation jobs configured | 4 |

| Dependency vulnerability reduction | 13.46% |

| Container vulnerability reduction | 17.28% |

| Targeted fixable high container findings removed | 100% |

| Reported cloud misconfiguration reduction | 100% |

| Hardened Terraform checks passed | 82 |

## 12. Evaluation Limitations

- Small synthetic threat detection dataset.

- No independent penetration testing.

- No enterprise-scale workload evaluation.

- Incomplete adversarial AI security evaluation.

- No live cloud infrastructure assessment.

- Unverified scanner report provenance.

- Security intelligence and scanner rules change over time.

- Residual container vulnerabilities remain.

- Remote CI execution requires verification.

- No authenticated enterprise access control.

## 13. Future Evaluation

Future development should include:

- Independent threat detection datasets.

- Adversarial prompt-injection testing.

- Authenticated remediation approval testing.

- Scanner report integrity validation.

- Software supply chain security assessment.

- Continuous security event processing.

- Enterprise-scale performance benchmarking.

- Live cloud security posture assessment.

- Independent security auditing.

## 14. Conclusion

AegisSOC demonstrates the integration of defensive

security engineering, AI-assisted investigation,

restricted tool execution, vulnerability assessment,

remediation verification and DevSecOps.

The evaluation demonstrates measurable security

improvements within controlled laboratory scenarios.

The platform remains a research and educational

implementation rather than a production-ready

security operations solution.

