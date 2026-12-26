# Tines

Tines is a no-code security automation and orchestration platform. It lets teams build workflows that connect to any system with an HTTP or API endpoint, without writing integration code and without waiting for a pre-built connector.

<!-- meta:start (written by scripts/build_doc_meta.py from data/doc_meta.yaml; do not edit) -->

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Who this is for</th><td>

SOC engineers and automation builders who run, tune or assess Tines

</td></tr>
<tr><th scope="row" align="left" valign="top">Level</th><td>

Intermediate

</td></tr>
<tr><th scope="row" align="left" valign="top">Reading time</th><td>

About 13 min (3,028 words at 230 words a minute)

</td></tr>
<tr><th scope="row" align="left" valign="top">Read this when</th><td>

You are evaluating or running Tines for security orchestration and automation, you are hardening its deployment, or you need to see where it fits in the program and what it shares data with

</td></tr>
<tr><th scope="row" align="left" valign="top">Start at</th><td>

[Architecture and how it works](#architecture-and-how-it-works), [Hardening and secure use](#hardening-and-secure-use), [Where it fits in the program](#where-it-fits-in-the-program)

</td></tr>
</table>

<details class="tsw-meta-more"><summary>More about this page (pairs with, last corrected, last reviewed)</summary>

<table class="tsw-meta-card">
<tr><th scope="row" align="left" valign="top">Pairs with</th><td>

[Incident Response Reference](/INCIDENT_RESPONSE_REFERENCE.md), [Secure Coding Reference](/SECURE_CODING_REFERENCE.md), [Cortex XSOAR](/platforms/cortex-xsoar.md), [Splunk Enterprise Security](/platforms/splunk.md)

</td></tr>
<tr><th scope="row" align="left" valign="top">Last corrected</th><td>

2026-12-25, added the product names (Tines Stories, Tines 3B), the three editions with usage limits and AWS Marketplace prices, action, credential, webhook and event-retention detail, role and hardening detail, and corrected the credential-store citation CWE-798 to CWE-522 ([#575](https://github.com/TeamStarWolf/TeamStarWolf/pull/575))

</td></tr>
<tr><th scope="row" align="left" valign="top">Last reviewed</th><td>

No review recorded yet

</td></tr>
</table>

</details>

<!-- meta:end -->

## What it is and where it fits

Tines automates the repetitive work that sits between security tools. It takes an input, calls out to one or more systems, shapes the data, and decides what to do next. Teams use it for triage, enrichment, containment, and routine operational tasks.

The platform's model is general. Because an action can call any HTTP or API endpoint, Tines is not limited to a catalog of supported products. If a system has an API, a story can talk to it.

In a security program, Tines is an automation and orchestration layer, similar in role to a SOAR platform. It does not detect threats or store endpoint data itself. It connects the tools that do and runs logic across them.

Tines's documentation calls the workflow product Tines Stories (Quickstart, Tines docs, updated 19 August 2026). Tines also sells Tines 3B, which its product page calls the complete environment for enterprise AI (Tines 3B, tines.com, read 25 December 2026). Tines 3B has its own documentation at docs.3b.tines.com (Home, Tines 3B Docs, read 25 December 2026). A Tines Stories tenant can be connected to a Tines 3B instance, which needs an admin account on both (Connecting Tines Stories to Tines 3B, Tines docs, updated 4 September 2026). A Tines-sold AWS Marketplace listing describes the platform as no-code automation for Security and IT teams (Tines (Partners), AWS Marketplace, read 25 December 2026).

## Architecture and how it works

A Tines deployment is built from a small set of concepts. Understanding them is enough to read most workflows.

- Stories are the workflows. A story is a diagram of connected actions that runs when it is triggered. Stories are the unit teams build, test, and change.
- Actions are the steps inside a story. The main action types are HTTP request (call an API), trigger (branch on a condition), transform (reshape data), send email, and AI (apply a model to text). The documentation gives each type its own page: Webhook, Receive Email, HTTP Request, Send Email, Event Transform, Condition, Send to Story, AI Agent and File (the nine action type pages, Tines docs, read 25 December 2026). The Actions page itself states there are eight types (Actions, Tines docs, updated 19 August 2026), so the page count of nine and that figure differ. Condition was formerly Trigger and is still referenced as Agents::TriggerAgent in the API (Condition, Tines docs); Send Email was formerly the Email Action (Send Email, Tines docs); Receive Email was formerly the IMAP Action (Receive Email, Tines docs).
- Webhooks receive data into a story. An external system posts to a webhook URL, and that event starts or feeds the workflow. Each Webhook action has a unique URL (Webhook, Tines docs, updated 16 December 2026).
- The credential store holds secrets that actions use to authenticate. Credentials are referenced by name rather than written into the action. An action references a stored secret through the CREDENTIAL formula key, which Tines substitutes at run time (Credentials, Tines docs, updated 24 November 2026).

Data moves through a story as structured events. Each action receives the events from the actions before it, does its work, and emits a result that later actions can read. This passing of events is how enrichment accumulates across a workflow. Events are JSON objects, timestamped and write-once (Events, Tines docs, updated 19 August 2026). The retention docs state that, starting 21 December 2026, each event will expire after its fixed retention period even if its story run is still active (Keep Events and Logs (Event Retention), Tines docs, updated 7 December 2026). The same page says that if an event expires during an active story run, downstream actions that rely on it may fail.

Because the HTTP request action is generic, Tines reaches new systems by configuration rather than by code. A team points an action at an endpoint, sets the method and body, and references a credential. No connector package is required.

## Key capabilities

- Stories: visual workflows that chain actions, branch on conditions, and loop over lists.
- HTTP request action: a general connector to any REST or HTTP API, which removes the dependence on pre-built integrations. It supports TLS 1.2 and 1.3, defaults to a 30 second timeout, and can send a request through a Tines Tunnel (HTTP Request, Tines docs).
- Transform action: data reshaping, parsing, and extraction between steps. The Event Transform action has several modes, including message only, explode, extract, deduplicate, delay, implode, throttle and automatic (Event Transform, Tines docs, updated 20 February 2026).
- Trigger action: conditional branching so a story takes different paths based on its data. A Condition action can have up to ten Paths, evaluated top to bottom with the first match winning (Condition, Tines docs, updated 10 November 2026).
- Send email action: notifications and human-in-the-loop messages.
- AI action: application of a model to classify, summarize, or extract from text within a workflow. The AI Agent action has a task mode and a chat mode and runs on a credits system, and the docs say its models run inside Tines's infrastructure (AI Agent, Tines docs, updated 20 October 2026). By default these features use Anthropic's Claude hosted through AWS Bedrock, and a tenant can configure its own provider (AI, Tines docs, updated 15 December 2026).
- Webhooks: inbound events that start or feed stories in near real time. A Webhook action also exposes rate_limit and match_rules options (Webhook, Tines docs).
- Credential store: named, centrally held secrets that actions use without exposing the values. The documented credential types are Text, JWT, OAuth2.0, AWS, HTTP Request, Mutual TLS and Multi Request, alongside product-specific connect flows (Credentials, Tines docs).

## Deployment and operations

Tines runs as a cloud-hosted service or as a self-hosted deployment that an organization operates itself. The self-hosted form suits teams that need the platform inside their own network boundary. Self-hosted Tines Stories is delivered as a set of Docker images (Before you begin, Tines docs, updated 19 August 2026). The docs list environments customers have used, including AWS ECS and EKS, Azure, Google Kubernetes Engine, Red Hat OpenShift, VMware and Docker Compose. That page asks buyers to contact their Account Executive or Customer Success Manager first, and the pricing article says the Business and Enterprise editions are available for self-hosting (Understanding Tines Stories pricing and packaging, explained.tines.com, 24 August 2026). To reach systems on private networks from the Tines cloud, Tines offers a Tunnel, deployed as a container that needs direct outbound connectivity to Cloudflare, and it is not supported for self-hosted deployments (Tunnel, Tines docs, updated 30 October 2026). The same page says to contact Tines support to enable the feature.

Deployments are divided into tenants. A tenant is an isolated workspace with its own stories, credentials, and members. Teams use tenants to separate environments or business units. A tenant is created when an organization purchases a Tines Stories plan or signs up for the free Community Edition (Quickstart, Tines docs, updated 19 August 2026). Within a tenant, Teams separate users, credentials, resources and stories, and a team member can reach only their own teams unless they are a tenant owner (Teams, Tines docs, updated 19 August 2026).

The license tier decides which features and limits are in force. Confirm entitlements against the tier in use rather than assuming a feature is present.

The pricing article names three editions: Community, Business and Enterprise (Understanding Tines Stories pricing and packaging, explained.tines.com, 24 August 2026). Its usage table gives flows as 3, starting at 30, and contact Tines across the three editions. It gives licensed teams as 1, starting at 1, and contact Tines, and users as 1, 100, and contact Tines. It gives events as 25,000 monthly, 1.5M daily, and contact Tines, and monthly AI run-time credits as 50, then contact Tines for both paid editions. It gives apps as 3 on Business and 5 on Enterprise, with the Community cell empty.

The article's feature buckets place Security Essentials (which lists SSO, audit logs and Tines Stories roles) as SSO only on Community, with Team Essentials (which lists Change Control) and Advanced Workflows on the paid editions. Enterprise Tenant Management (which lists Custom Roles and SCIM) and a Dedicated Cloud Tenant are Enterprise only, and the add-ons (Cases, AI run-time credits, Tunnels, Tenants, Flows, Teams and Apps) are marked for the paid editions. The article lists no price.

The pricing page shows two cards: Explore, a Free edition with unlimited users, spaces and connectors, three live workflows and a one-time 50 dollar AI allowance, and Deploy, Paid editions with no figure (Pricing, tines.com, read 25 December 2026). The Tines 3B page says the Explore plan is the free version of Tines 3B, and its FAQ describes the pricing approach as a platform license model (Tines 3B, tines.com, read 25 December 2026). Three Tines-sold AWS Marketplace listings carry quote-on-request dimensions only, all read 25 December 2026. Tines by Tines shows a Custom dimension at 250,000 dollars per 12 months, with 24- and 36-month contracts at 500,000 and 750,000 dollars (Tines by Tines, AWS Marketplace). Tines (Partners), marked partners only, shows a Custom Pricing dimension at 250,000 dollars per 12 months (Tines (Partners), AWS Marketplace). Both descriptions say to contact Tines for custom pricing. Tines 3B by Tines shows a 3B Custom dimension at 25,000 dollars per 12 months and a per-unit Tines 3B row at one cent that says to contact sales (Tines 3B by Tines, AWS Marketplace).

Operationally, teams version and test stories before putting them into production, watch which stories run most often, and review the external endpoints each story calls. A story that takes an action in another system deserves closer review than one that only reads data.

## Integrations and data flow

Data enters Tines through a webhook, a scheduled run, or a manual start. The entry event carries the input the story works on. The Receive Email action emits events for new mail on an IMAP server or sent to a uniquely generated address (Receive Email, Tines docs). The docs also note that actions can run on a schedule or on receiving an event (Actions, Tines docs, updated 19 August 2026).

Actions then process that event. An HTTP request action queries an external API; a transform action reshapes the response; a trigger action branches on the result. Each step passes its output forward, so later actions build on earlier ones.

Outbound calls act on other systems. A story can tell an endpoint tool to isolate a host, a ticketing system to open a case, or an identity provider to disable an account. These calls use credentials from the credential store.

Because any endpoint is reachable, data flow is defined per story rather than fixed by a connector. This flexibility means the security of a workflow depends on how it is built and which endpoints it is allowed to call.

## Adversary perspective

Tines runs logic and holds credentials across connected systems, so adversaries value the credential store and the stories' outbound reach, and the platform and its webhooks are themselves a target. The defensive steps are in the "Hardening and secure use" section that follows.

### Evasion and tampering

- Suppressing or altering workflows (ATT&CK T1685, Disable or Modify Tools): with access an attacker can disable or edit a story so a detection-driven action never runs, or change it to hide its own activity.
- Credential store abuse: the store holds secrets that authenticate to connected systems, so a compromise turns those into a foothold that can isolate hosts, open or close tickets, or disable accounts ([CWE-522](https://cwe.mitre.org/data/definitions/522.html)). CWE-522, Insufficiently Protected Credentials, covers a product that transmits or stores authentication credentials by an insecure method open to interception or retrieval (CWE-522, cwe.mitre.org, read 25 December 2026). It names the weakness such an attack relies on, not a finding that Tines stores credentials insecurely.
- Webhook and endpoint abuse: because the HTTP action can call any endpoint, an unreviewed or altered story can send data to an unintended destination, and an exposed webhook URL can be driven with crafted input to trigger actions ([CWE-862](https://cwe.mitre.org/data/definitions/862.html)). By default a webhook's secret is part of its URL, and the access control can be set to Public, where no secret or authentication is enforced (Webhook, Tines docs).

### Residual risk and own exposure

Automation acts only on the events it receives, and a call that returns success has not proven the target acted. The platform concentrates credentials and can reach many systems, so its servers, tenants, and webhooks are high-value and belong in the patch and monitoring scope.

### Why it matters

Treat story changes, credential use, and the list of outbound endpoints as detection and review signals, and gate consequential actions. See [the red team reference](/RED_TEAM_REFERENCE.md) for the evasion techniques and [the incident response reference](/INCIDENT_RESPONSE_REFERENCE.md) for response integrity.

## Hardening and secure use

Keep secrets in the credential store, not in action bodies or story inputs. Hardcoded secrets are a known weakness (CWE-798: Use of Hard-coded Credentials). The credential store lets an action authenticate without the value ever appearing in the story definition. If a credential's value is instead saved in an action's options, the docs say it is stored in plain text (Credentials, Tines docs, updated 24 November 2026). Anyone who can view the story can then read it, and it is copied into story versions and exports. When plaintext credential blocking is on for a tenant, saving an action fails if the save adds the value of a credential that the action's team can access. Self-hosted deployments do not have the feature yet, and values shorter than 12 characters, or that are only a hostname, a bare origin or an email address, are not checked. The same page notes that a third-party service may return a credential's value in its response, which then lands in an emitted event.

Apply role-based access so members get only the permissions their work needs. Building and editing stories, and managing credentials, are higher-trust tasks that should be limited to fewer people. Tines has two tenant roles, User and Tenant owner (User administration, Tines docs, updated 19 August 2026). Teams define per-team roles (Team Admin, Editor, Viewer, Case manager, Dashboard manager, Dashboard viewer and Workbench user), and a user has one role per team (Teams, Tines docs, updated 19 August 2026). A tenant can have at most 25 custom roles, which are part of Enterprise Tenant Management and start from default roles the page names viewer, builder and manager (Custom roles, Tines docs, updated 17 November 2026). Of those three names, only Viewer is also a role on the Teams page.

Put change control on stories. A story that acts on live systems can cause real harm if changed carelessly. Test in a separate tenant or a draft, review changes, and promote deliberately. With change control enabled a story is live and read-only, and changes are made in a draft that goes through review and approval (Change Control, Tines docs, updated 4 November 2026). A tenant setting to require approval for all changes forces the approver to differ from the requester (Change Control, Tines docs admin section, updated 26 June 2026). A Team Admin can bypass it in an emergency, which sends a notification to the change control webhook.

Scope API tokens to least privilege for every connected system. A story needs only the access its actions require. A read-only task should hold a read-only token, so a mistake or a compromise cannot do more than the workflow was meant to do.

Review the endpoints stories are permitted to reach. Because the HTTP action can call anything, an unreviewed story could send data to an unintended destination. Treat the list of outbound endpoints as part of the security review. Action egress control lets tenant owners set an allowlist of IPs or FQDNs for HTTP Request destinations and of FQDNs for Send Email domains (Action egress control, Tines docs, updated 26 February 2026). The rules also apply to HTTP Request type credentials. By default an FQDN not on the list is still allowed if it resolves to a listed IP, which can be turned off, and tunnelled requests are covered only when their own option is enabled.

Audit logs record each change a user makes to data in the tenant, and are readable by tenant admins and users with the AUDIT_LOG_READ permission (Audit logs, Tines docs, updated 2 September 2026). They are retained two years by default. The pricing article lists audit logs under Security Essentials, which is SSO only on Community Edition (Understanding Tines Stories pricing and packaging, explained.tines.com, 24 August 2026). Single sign-on is available on all tenants, paid and Community Edition alike (Single sign-on, Tines docs, updated 1 October 2026), while IP access control is available only on dedicated cloud tenants (IP access control, Tines docs, updated 29 May 2025). A webhook's access control has four options, Public, Secret (the default), Team and Tenant, and the Team and Tenant options require a Tines API key on each request (Webhook, Tines docs, updated 16 December 2026).

## Where it fits in the program

Tines is the automation and orchestration layer for a security team. It reduces manual effort in triage, enrichment, and routine operations, and it connects tools that do not integrate directly.

For vulnerability management, Tines can automate ticket creation, finding enrichment, and follow-up on overdue items by calling the APIs of the scanning and ticketing tools. It coordinates those systems rather than replacing them.

The platform's general reach is both its strength and its exposure. Credential handling, access control, change control, and endpoint review decide whether that reach stays safe.

## Resources

- Tines documentation
- Tines University training
- Tines Story Library reference
- The Tines Stories documentation at tines.com/stories/docs, the pages cited here (read 25 December 2026).
- Understanding Tines Stories pricing and packaging (explained.tines.com, updated 24 August 2026).
- The Tines by Tines, Tines (Partners) and Tines 3B by Tines listings on AWS Marketplace (read 25 December 2026).

## Related pages

- [Platforms index](/platforms/README.md)
- [Incident response reference](/INCIDENT_RESPONSE_REFERENCE.md)
- [Secure coding reference](/SECURE_CODING_REFERENCE.md)
- [Cortex XSOAR](/platforms/cortex-xsoar.md)
- [Splunk](/platforms/splunk.md)
