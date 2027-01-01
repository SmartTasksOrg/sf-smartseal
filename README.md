# sf-smartseal — seal what you ship — a signed receipt anyone can verify

**Produce a tamper-evident receipt for a deliverable, so anyone can verify what they received.**

```
pip install sf-smartseal        # one command · imports out of the box
```

Keywords: content integrity · tamper-evident receipt · artifact signing · supply chain provenance · deliverable verification · hash manifest · SBOM receipt.

🏛 **Maps to:** NIST SI-7 / AU-10 · ISO 27001 A.8.24 · EU AI Act Art.12 — supporting technical controls + audit evidence, **not** a compliance product (see COMPLIANCE-CROSSWALK.md; not legal advice).

---

<!-- smarttasks-stackmap -->
## ðŸ§± Where this fits in the stack

Position of **sf-smartseal** in the SmartTasks / IAIso dependency graph, derived from the repos' own manifests. Full map: [dependency & link matrix](https://github.com/SmartTasksOrg/IAISO/blob/main/IAIso/DEPENDENCY_MATRIX.md).

**Supporting repos it depends on (upstream):** none declared â€” this repo stands alone at the base of its chain.

**Dependent repos that build on it (downstream):** none declared yet.

```mermaid
flowchart TD
  sf_smartseal([sf-smartseal]):::self
  fam([SmartTasks / IAIso family]) -.composes with.- sf_smartseal
  classDef self fill:#0b6,stroke:#073,color:#fff;
```
<!-- /smarttasks-stackmap -->

## 🔎 Symptoms you may be seeing

- You **can't prove a file is exactly what you shipped** — or that it wasn't altered.
- A recipient **changed a deliverable and claimed it was yours**.
- You need a **verifiable receipt** attached to what you hand off.
- **Supply-chain / provenance** questions have no answer for your artifacts.

## 👥 Who this is for

Anyone handing off files that matter — vendors, agencies, data providers — and the recipients verifying them.

## ⚠️  The problem

Once a file leaves your hands, 'is this the one you sent?' has no answer. A signed receipt turns that into a yes/no anyone can check.

## 🔥  The risk

| if this happens … | area | unchecked |
|---|---|:--:|
| file altered after handoff | integrity | ✕ undetected |
| 'that's not what you sent' | provenance | ✕ unprovable |
| no verifiable record | audit | ✕ none |

## ✅  The solution

```python
from sf_smartseal.core import seal, verify
receipt = seal("deliverable.pdf")            # signed, hash-based receipt
verify("deliverable.pdf", receipt)           # VerifyResult(valid, tampered)
```

## 🔌  Snaps into your stack

| you have | the one line |
|---|---|
| a file to hand off | `seal(path)` → Receipt |
| a received file | `verify(path, receipt)` → VerifyResult |
| a signer identity | `seal(path, signer=…)` |

## ▶  Reproduce *your* symptom in 60 seconds

```
python -m pytest tests/test_symptoms.py -q
python tests/test_symptoms.py
```

## 🔬  Proof

```
 ✓ imports out of the box
 ✓ seal()/verify() detect any change to the bytes
 ✓ symptom tests pass — real seal() then a detected tamper
```

## 🧩 The rest of the stack — this is one control; the family is the moat

| the gap this package doesn't close alone | the sibling that does |
|---|---|
| scrub secrets before sealing | **sf-smartpangolin** |
| standardize the package | **sf-smartstandard** |

Closure is a property of the **stack** (24 installable packages + `iaiso-layer0-governor`, the out-of-process Layer-0 enforcer) plus the infra you run (egress proxy, the hypervisor/KVM host) — not of any single package.

Part of the IAIso / Smart family. Apache-2.0.

<!-- smarttasks-funding -->
## Supporting this work

Open-source work from **[SmartTasks.Cloud](https://smarttasks.cloud)**. We give back about 80% of
what we learn building SmartTasks - the vetted registry, [IAIso](https://github.com/SmartTasksOrg/IAISO)
and SmartFabric - as free, open tools, and we're for keeping a **human in the loop (HITL)**. Two ways
to keep it going:

- **[Fund the work](https://smarttasks.cloud/open-source)** - one-time or monthly, any amount helps
  keep these tools free. Already a monthly supporter? [Manage it here](https://smarttasks.cloud/open-source/manage).
- **[Rep the crew that keeps a human in the loop](https://smarttasks.cloud/shop)** - HITL merch
  (print-on-demand, U.S. shipping). The badge; the mission is the point.

Prefer not to spend anything? Sign up for updates on the same page - and share the work.
