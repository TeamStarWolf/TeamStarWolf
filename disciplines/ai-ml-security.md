# AI / ML Security

AI/ML security addresses the attack surface introduced by machine learning systems: the training pipeline, model artifacts, inference APIs, and the data they depend on. As ML systems move into high-stakes domains (fraud detection, autonomous vehicles, medical diagnosis, security tooling itself), the consequences of adversarial manipulation grow from academic curiosity to critical business and safety risk.

AI/ML security practitioners must understand both how to attack ML systems (poisoning training data, extracting model parameters, generating adversarial examples) and how to defend them (adversarial training, differential privacy, model monitoring, supply chain controls for ML artifacts). This discipline connects deeply with application security, cloud security, MLOps, and the emerging field of AI governance.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

Engineers and security practitioners securing ML pipelines, models, and inference APIs

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Beginner to advanced

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 12 min (2,744 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are learning the security risks at each phase of the ML lifecycle, from training data to deployment, and the controls and governance that address them

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Where to Start](#where-to-start), [ML Lifecycle Attack Surface](#ml-lifecycle-attack-surface), [MLOps Security](#mlops-security)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-02, EU AI Act dates, Article 5 biometric authorisation and Article 6(1) scope; differential privacy as a privacy control and partial poisoning mitigation; SP 800-53 rows and red-teaming under CA-8(2); ATLAS 2026.11 ids and names; CISSP outline, the retired AWS ML exam and the ISACA AAISM / CompTIA SecAI+ note; book authors; ModelScan formats; and vendor/tool status (Protect AI, Lakera, CalypsoAI, Robust Intelligence, ART, Counterfit, Audit-AI, garak) ([#479](https://github.com/TeamStarWolf/TeamStarWolf/pull/479))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## Where to Start

| Level | Description | Free Resource |
|-------|-------------|---------------|
| Beginner | Understand the ML lifecycle and where security concerns arise at each stage. Learn the key threat categories: data poisoning, model extraction, adversarial examples, and membership inference. No prior ML security experience required | [NIST AI Risk Management Framework (AI RMF 1.0)](https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.100-1.pdf) (1.0; being revised under the White House AI Action Plan) |
| Intermediate | Study MITRE ATLAS (the ML-equivalent of ATT&CK), implement basic adversarial example generation with Foolbox or ART, and assess an MLOps pipeline (MLflow, DVC) for security weaknesses including model registry access controls and CI/CD integration | [MITRE ATLAS Navigator](https://atlas.mitre.org) |
| Advanced | Design adversarial training pipelines, implement differential privacy in model training (using TensorFlow Privacy or Opacus), conduct model extraction attacks against black-box APIs in a lab or with authorisation, and build ML-specific threat models integrating ATLAS techniques with NIST AI RMF risk assessments | [Adversarial Robustness Toolbox (ART) Documentation](https://adversarial-robustness-toolbox.readthedocs.io) |

## Free Training

| Platform | URL | What You Learn |
|----------|-----|----------------|
| MITRE ATLAS | https://atlas.mitre.org | Adversarial ML tactics, techniques, case studies: the AI security equivalent of ATT&CK |
| NIST AI RMF | https://www.nist.gov/itl/ai-risk-management-framework | Govern, Map, Measure, Manage functions for AI risk; free playbook and framework (1.0 is being revised under the White House AI Action Plan) |
| Google AI Principles | https://ai.google/principles/ | Google's AI principles and responsible-AI approach, including fairness, interpretability, and security in ML system design |
| Microsoft Responsible AI Resources | https://www.microsoft.com/en-us/ai/responsible-ai | Azure AI security architecture and responsible AI tooling |
| Adversarial Robustness Toolbox Tutorials | https://github.com/Trusted-AI/adversarial-robustness-toolbox/tree/main/notebooks | Hands-on Jupyter notebooks for ART attacks and defenses |
| garak Documentation | https://docs.garak.ai/ | LLM vulnerability scanner (maintained by NVIDIA): probing models for harmful outputs, prompt injection, and leakage |
| CleverHans Tutorials | https://github.com/cleverhans-lab/cleverhans | Adversarial example generation and defense implementation tutorials |

## Tools & Repositories

| Tool | Description | Link |
|------|-------------|-------|
| Adversarial Robustness Toolbox (ART) | IBM-created, now a Linux Foundation AI & Data project; Python library for adversarial attacks and defenses across ML frameworks (TensorFlow, PyTorch, Keras, scikit-learn) | https://github.com/Trusted-AI/adversarial-robustness-toolbox |
| Foolbox | Fast and flexible adversarial attack library with a broad set of attack methods; works with PyTorch, TensorFlow, and JAX | https://github.com/bethgelab/foolbox |
| CleverHans | Reference implementation of adversarial example attacks and defenses; created by Ian Goodfellow and Nicolas Papernot (Google Brain), per the project's repository | https://github.com/cleverhans-lab/cleverhans |
| TextAttack | Adversarial attacks, data augmentation, and adversarial training for NLP models | https://github.com/QData/TextAttack |
| garak | LLM vulnerability scanner (maintained by NVIDIA): probes language models for prompt injection, data leakage, hallucination, harmful outputs, and jailbreak susceptibility | https://github.com/NVIDIA/garak |
| ModelScan | Scans ML model files (Pickle and its variants, H5/Keras, TensorFlow SavedModel; no ONNX) for unsafe serialization payloads and supply-chain attacks. Serialization scanning does not certify a model is free of behavioral backdoors | https://github.com/protectai/modelscan |
| Counterfit | Microsoft's CLI for security testing of AI systems: supports black-box and white-box attacks across multiple frameworks; now archived on GitHub (read-only; last updated July 2025) | https://github.com/Azure/counterfit |
| PrivacyMeter | Membership inference attack framework for evaluating training data privacy leakage from deployed models | https://github.com/privacytrustlab/ml_privacy_meter |
| Audit-AI | Fairness and bias auditing toolkit with security implications for discriminatory model behavior; no commits since 2020 | https://github.com/pymetrics/audit-ai |
| TensorFlow Privacy / Opacus | Libraries for differentially private training of TensorFlow and PyTorch models respectively | https://github.com/tensorflow/privacy |

## Commercial Platforms

| Platform | Description |
|----------|-------------|
| HiddenLayer Model Scanner | Enterprise ML model security platform detecting backdoors, poisoning, and adversarial vulnerabilities in model artifacts |
| Protect AI Guardian (Protect AI, now part of Palo Alto Networks) | ML model and pipeline security platform; integrates with model registries (MLflow, Hugging Face, SageMaker) |
| Robust Intelligence (now part of Cisco) | AI security testing platform covering adversarial robustness, data quality, and model risk assessment |
| Arthur AI | ML monitoring platform with drift detection, fairness monitoring, and anomalous prediction alerting |
| Fiddler AI | Explainability and monitoring platform with security-relevant anomaly detection in model outputs |
| Microsoft Azure Responsible AI | Integrated suite in Azure ML for interpretability, fairness, differential privacy, and adversarial robustness |
| AWS SageMaker Clarify | Bias detection and model explainability with data drift monitoring for deployed SageMaker models |
| Google Vertex AI Model Monitoring | Production ML monitoring for data drift, prediction skew, and anomalous inference patterns |
| Lakera Guard (Lakera; Check Point acquisition announced 16 Sep 2025) | Real-time LLM security gateway detecting prompt injection, sensitive data leakage, and policy violations |
| CalypsoAI (now part of F5; calypsoai.com redirects to F5's AI Guardrails) | Enterprise AI security platform for testing, monitoring, and governing LLM deployments |

## NIST 800-53 Control Alignment

| Control | Family | Relevance |
|---------|--------|-----------|
| SA-11 | System and Services Acquisition | Developer Testing and Evaluation: the developer runs the control's test types (unit, integration, system, regression) to the organization-defined frequency and depth, with an assessment plan, evidence and flaw remediation. For an applicable ML system, scope defensively-framed adversarial evaluation into the test plan and retain results; the base control is not an AI-testing mandate, and AI risk guidance is in the NIST AI RMF |
| SA-15 | System and Services Acquisition | Development Process, Standards, and Tools: the developer's documented secure development process; AI practices such as data lineage and model validation can support it, though the control does not itself mandate them |
| RA-3 | Risk Assessment | Risk Assessment: a general risk-assessment control; an AI/ML risk assessment (adversarial threats, model failure modes, data-privacy risks) is one application |
| SI-3 | System and Information Integrity | Malicious Code Protection: scanning model artifacts for unsafe serialization and known-bad patterns; this does not guarantee a model is free of behavioral backdoors |
| SC-28 | System and Communications Protection | Protection of Information at Rest: encryption of training datasets, model weights, and feature stores |
| AU-6 | Audit and Accountability | Audit Record Review, Analysis, and Reporting: monitoring inference API logs for extraction attack patterns (unusual query volumes, boundary exploration) |
| CA-8(2) | Assessment, Authorization, and Monitoring | Red Team Exercises: adversarial assessment (red-teaming) of ML systems (CA-2 covers control assessments generally) |

## ATT&CK and MITRE ATLAS Coverage

Names and tactics follow MITRE ATLAS 2026.11 (`dist/v6/ATLAS-2026.11.yaml` in mitre-atlas/atlas-data).

| Technique ID | Name | Tactic / Source | Relevance |
|-------------|------|-----------------|-----------|
| AML.T0043 | Craft Adversarial Data | MITRE ATLAS: AI Attack Adaptation (AML.TA0001) | Generating adversarial examples that cause misclassification in deployed models |
| AML.T0006 | Active Scanning | MITRE ATLAS: Reconnaissance | Probing ML APIs to enumerate model type, architecture, and boundaries |
| AML.T0024 | Exfiltration via AI Inference API | MITRE ATLAS: Exfiltration | Using repeated API queries to extract training data or reconstruct model parameters (model extraction / membership inference) |
| AML.T0020 | Training Data Poisoning | MITRE ATLAS: Persistence | Corrupting training datasets to introduce backdoors or degrade model performance |
| AML.T0031 | Erode AI Model Integrity | MITRE ATLAS: Impact | Systematic degradation of model accuracy through adversarial data injection |
| T1588.001 | Obtain Capabilities: Malware | Resource Development | Acquiring or building adversarial example generators targeting specific production models |
| T1059 | Command and Scripting Interpreter | Execution | Compromising MLOps CI/CD pipelines to inject malicious training code or poisoned data |
| T1190 | Exploit Public-Facing Application | Initial Access | Exploiting insecure ML serving endpoints (unauthenticated Jupyter notebooks, MLflow, Kubeflow) for initial access |
| T1552 | Unsecured Credentials | Credential Access | Credentials embedded in ML training scripts, notebooks, or committed to model repositories |
| T1485 | Data Destruction | Impact | Deletion or corruption of training datasets or model artifacts, destroying months of ML work |

## ML Lifecycle Attack Surface

Each phase of the ML lifecycle presents distinct security threats:

| Phase | Key Threats | Defensive Controls |
|-------|-------------|-------------------|
| Data Collection | Data poisoning, adversarial web scraping, copyright/PII violations in training data | Data lineage tracking, input validation, anomaly detection on collected data |
| Data Preprocessing | Feature store tampering, label flipping, embedding injection | Signed data artifacts, access controls on feature stores, reproducible preprocessing |
| Model Training | Backdoor injection via poisoned data, supply chain attack on base models, compute resource theft | Isolated training environments, model and dataset provenance, signed data and verified base-model sources, restricted and logged write access, anomaly auditing of training data, reproducible training; differential privacy where individual-level privacy is the goal (define the protected unit and privacy parameters and evaluate the guarantees): primarily a formal privacy-loss bound, and at most a partial, accuracy-costly mitigation for poisoning (NIST AI 100-2e2025) |
| Model Evaluation | Gaming evaluation metrics, test set contamination | Held-out test sets with strict access controls, multiple evaluation metrics, red-team evaluation |
| Deployment | Model file malware (pickle exploits), insecure serving infrastructure, container escape | ModelScan, signed model artifacts, container security, API authentication |
| Inference | Adversarial examples, model extraction, membership inference, evasion attacks | Rate limiting, input validation, output monitoring, adversarial training |
| Monitoring | Alert fatigue, drift masking, adversarial drift injection | Behavioral baselines, statistical drift detection, anomalous query pattern alerting |

## LLM-Specific Threats

For Large Language Model security, see the related disciplines below. Key LLM-specific attack categories not covered in classical ML security include:
- Prompt Injection: Adversarial inputs that override system instructions or hijack model behavior
- Jailbreaking: Bypassing safety filters and content policies through crafted prompts
- Training Data Memorization: Models that regurgitate verbatim training data including PII and credentials
- Indirect Prompt Injection: Malicious instructions embedded in documents, web pages, or tool outputs that the LLM processes

See [Adversarial AI Attacks](/disciplines/adversarial-ai-attacks.md) and [AI LLM Security](/disciplines/ai-llm-security.md) for detailed LLM threat coverage.

## Certifications

| Certification | Issuer | Level | Notes |
|--------------|--------|-------|-------|
| CISSP | ISC2 | Advanced | A broad security credential; ISC2's current outline covers eight domains and interweaves AI-specific security tasks across them (for example AI ethics in Domain 1, defending adversarial attacks and prompt injection in Domain 3, and ML/AI-based tools in Domain 7). A revised outline takes effect 15 April 2027 |
| Google Professional ML Engineer | Google | Intermediate | ML pipeline design, model deployment, and MLOps: foundational for ML security understanding |
| AWS Certified Machine Learning Engineer - Associate | AWS | Associate | Building, deploying and operationalizing ML workloads on AWS (SageMaker, ML pipelines), including access control and data security; AWS's current associate-level ML engineering certification (AWS also offers other AI and ML certifications; the earlier AWS Certified Machine Learning - Specialty exam was retired, last exam day 31 March 2026) |
| Stanford Online AI Professional Program | Stanford Online | Intermediate | Broad AI/ML foundations with modules on AI ethics and responsible deployment |
| CDMP (Certified Data Management Professional) | DAMA | Intermediate | Data governance and quality: foundational for training data security |
| CompTIA AI Essentials (a 2-3 hour beginner-friendly course with a competency assessment, not a certification exam) | CompTIA | Entry | Entry-level AI concepts including basic security and ethical considerations |

*Note: Dedicated AI-security certifications have since appeared, including ISACA's Advanced in AI Security Management (AAISM) and CompTIA SecAI+ (launched February 2026). Many practitioners still combine a security credential (CISSP, OSCP) with ML engineering credentials and MITRE ATLAS expertise.*

## Learning Resources

| Resource | Type | Notes |
|----------|------|-------|
| *Wild Patterns: Ten Years After the Rise of Adversarial Machine Learning*: Battista Biggio & Fabio Roli | Paper | Foundational survey of adversarial ML; comprehensive taxonomy of attacks |
| *Trustworthy Machine Learning*: Kush R. Varshney | Online Book | Free resource covering robustness, privacy, fairness, and interpretability in ML | 
| MITRE ATLAS Case Studies | Online | Real-world documented adversarial ML attacks against production systems |
| NIST AI RMF 1.0 and Playbook | Standard | US government framework for AI risk: Govern, Map, Measure, Manage functions; AI RMF 1.0 is being revised under the White House AI Action Plan |
| *Security and Machine Learning*: Nicolas Papernot (University of Toronto, Vector Institute) | Talks/Papers | Seminal research on adversarial examples, distillation as defense, and membership inference |
| Adversarial Robustness Toolbox Notebooks | Jupyter | Hands-on implementation of 40+ attack and defense methods |
| *The Malicious Use of Artificial Intelligence*: Brundage et al. | Paper | Comprehensive survey of AI security threats; free PDF |
| HiddenLayer ML Threat Intelligence Blog | Blog | Practical ML security research including model scanning and supply chain attacks |
| OWASP Machine Learning Security Top Ten | Draft project | Emerging OWASP project (draft) covering the top ML security risks |
| *Stealing Machine Learning Models via Prediction APIs*: Tramèr et al. | Paper | Foundational model extraction attack paper |

## MLOps Security

ML Pipeline Attack Surface

| Pipeline Stage | Attack Surface | Threat | Defense |
|---------------|---------------|--------|---------|
| Data collection | Web scraping, third-party data sources | Data poisoning, privacy violation | Curate sources; verify provenance; anomaly detection on inputs; differential privacy where individual-level privacy is a goal (primarily a privacy control; at most a partial, accuracy-costly poisoning mitigation per NIST AI 100-2e2025) |
| Data labeling | Crowdsourced labeling (MTurk, Scale AI) | Label poisoning; backdoor injection | Label verification; redundant labeling; label poisoning detection |
| Model training | Cloud compute, shared infrastructure | Model theft via co-tenancy; gradient inversion in FL | Confidential computing (TEEs); secure aggregation in FL |
| Model storage | S3 buckets, MLflow, Hugging Face | Model exfiltration; malicious deserialization | Access controls; model signing; malicious file scanning |
| Model serving | REST API, gRPC endpoints | Adversarial inputs; model extraction; DoS | Rate limiting; input validation; anomaly detection; authentication |
| Model monitoring | Feedback loops | Concept drift exploitation; label manipulation | Drift detection; human review of edge cases |

MLOps Security Tooling

| Tool | Purpose |
|------|---------|
| ModelScan | Scan model files for unsafe serialization (Pickle variants, H5/Keras, TensorFlow SavedModel; no ONNX today, so verify support per artifact against the release docs) |
| Garak | LLM vulnerability scanner (jailbreaks, injection, toxicity probes) |
| Adversarial Robustness Toolbox (ART) | IBM-created, now a Linux Foundation AI & Data project; adversarial attack generation and defense evaluation |
| Foolbox | Adversarial example library with many attack algorithms |
| TextAttack | Adversarial examples for NLP models |
| PrivacyMeter / ML Privacy Meter | Membership and attribute inference evaluation and privacy-risk auditing (the same project, privacytrustlab/ml_privacy_meter) |
| TFX (TensorFlow Extended) | ML pipeline with built-in data validation |

Supply Chain Security for AI
- Model provenance: Who trained the model? On what data? With what code?
- Hugging Face model scanning: ModelScan (`modelscan -p model.pkl`): detects malicious code in serialized models
- Serialization security: PyTorch saves in formats that can embed executable code; only load from trusted sources
- Safe serialization: SafeTensors format (Hugging Face): safe alternative for model weights storage
- Dataset auditing: Check for duplicates, label errors (Cleanlab), PII in training data, copyright issues

## AI Security Governance

NIST AI Risk Management Framework (AI RMF; 1.0 is being revised under the White House AI Action Plan)
- Govern: Policies, accountability, organizational practices for AI risk
- Map: Categorize AI risks in context of application
- Measure: Analyze, assess, and track identified risks
- Manage: Prioritize and implement risk treatments

EU AI Act (2024): Risk Tiers

| Risk Level | Examples | Requirements |
|-----------|---------|-------------|
| Unacceptable (Banned) | Social scoring, subliminal manipulation; real-time remote biometric identification in public for law enforcement, prohibited but with narrow statutory exceptions (Member States may authorize it by law for the Annex II serious offences punishable by at least four years, targeted searches for victims or missing persons, or an imminent threat to life or a terror attack), under prior authorisation by a judicial or independent administrative authority whose decision is binding; in urgent cases use may begin if authorisation is requested within 24 hours (Article 5) | Most prohibitions apply since 2 Feb 2025; the nudification prohibition added by the AI Omnibus applies from 2 Dec 2026 |
| High Risk | Critical infrastructure, employment screening, credit scoring, law enforcement | Conformity assessment, transparency, human oversight, logging |
| Limited Risk | Chatbots, deepfakes | Transparency obligations (disclose AI nature) |
| Minimal Risk | Spam filters, recommendations | No specific requirements |

The table is a summary. The AI Act entered into force on 1 August 2024 and most of its provisions apply from 2 August 2026. Under Article 6(1) a system is high-risk when the AI system is a safety component of a product, or is itself a product, that is covered by the EU product legislation in Annex I and that requires third-party conformity assessment; a system is also high-risk for the Annex III use cases. Conformity assessment, transparency, human oversight and logging follow from that classification. Application is phased: most prohibitions since 2 February 2025, the nudification prohibition from 2 December 2026, and governance and general-purpose-model rules since 2 August 2025. Under the AI Omnibus (Regulation (EU) 2026/1744, in force 27 July 2026), the high-risk rules apply from 2 December 2027 for Annex III use cases and from 2 August 2028 for AI embedded in regulated products (Annex I). Sources: the European Commission's regulatory-framework and FAQ pages for Regulation (EU) 2024/1689 and the AI Omnibus.

Responsible AI Principles
- Fairness: Detect and mitigate algorithmic bias (demographic parity, equalized odds)
- Transparency: Model cards, datasheets for datasets, explainable AI (SHAP, LIME)
- Privacy: Differential privacy, federated learning, data minimization
- Robustness: Adversarial testing; certified defenses; redundancy
- Accountability: Human oversight; audit trails; clear ownership of AI decisions

Bias and Fairness Testing
```python
# Fairlearn: fairness metrics and mitigation
from fairlearn.metrics import demographic_parity_difference, equalized_odds_difference

# Check if predictions differ across demographic groups
dpd = demographic_parity_difference(y_true, y_pred, sensitive_features=gender)
eod = equalized_odds_difference(y_true, y_pred, sensitive_features=gender)

print(f"Demographic Parity Difference: {dpd}")  # 0 = equal selection rates across groups, not proof of fairness
print(f"Equalized Odds Difference: {eod}")
```

A demographic parity difference of 0 means the groups evaluated have equal observed selection rates under the chosen data and grouping. It does not establish fairness, comparable error rates, or the absence of selection or measurement bias. Report group sizes and uncertainty, inspect error-rate differences and data quality, and choose fairness measures that reflect the real harms in the use case.

## Related Disciplines

- [Adversarial AI Attacks](/disciplines/adversarial-ai-attacks.md)
- [AI LLM Security](/disciplines/ai-llm-security.md)
- [Application Security](/disciplines/application-security.md)
- [Cloud Security](/disciplines/cloud-security.md)
- [Supply Chain Security](/disciplines/supply-chain-security.md)
- [Data Security](/disciplines/data-security.md)
- [DevSecOps](/disciplines/devsecops.md)
