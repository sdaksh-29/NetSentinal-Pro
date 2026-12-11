# NetSentinel Pro — Documentation Index

This folder contains the academic documentation of **NetSentinel Pro — Advanced Real-Time Network Intrusion
Detection, Threat Intelligence and 3D Network Visualization Platform**. The technical facts in these documents
(detection rules, thresholds, risk scoring, database tables, API routes) are taken from the real code, and every
test number comes from the real test runs recorded in `docs/test_results.json`.

## 1. Deliverables

| File | What it is |
|---|---|
| `docs/NetSentinel_Pro_Project_Report.docx` | Project report (Word): cover, certificate, declaration, acknowledgement, abstract, table of contents, lists of figures/tables and 26 chapters (Introduction … References). |
| `docs/NetSentinel_Pro_Project_Report.pdf` | PDF version of the same report (same text, numbering and figures), with page numbers in the table of contents. |
| `docs/NetSentinel_Pro_Presentation.pptx` | Presentation (15 slides, 16:9, dark-navy theme, speaker notes on every slide). |
| `VIVA_QUESTIONS.md` (project root) | Viva preparation: questions with short answers that match the implementation (thresholds, scoring formula, architecture …). |
| `docs/diagrams/*.png` | Nine diagrams: `system_architecture`, `dfd_level0`, `dfd_level1`, `use_case`, `class_diagram`, `sequence_detection`, `er_diagram`, `detection_flowchart`, `deployment`. |
| `docs/diagrams/src/*.dot` | Graphviz sources of the Graphviz-drawn diagrams. |

Supporting documents:

| File | Content |
|---|---|
| `docs/TEST_REPORT.md`, `docs/test_results.json`, `docs/test-results/` | Results of the real test runs (backend pytest, frontend Vitest, build/lint, browser end-to-end checks, live-capture self-test). Produced by `tools/collect_test_results.py`. |
| `docs/screenshots/*.png` | Screenshots captured from the running application by `tools/e2e_check.py`. |
| `docs/API_REFERENCE.md` | REST + WebSocket contract. |
| `docs/DEMO_GUIDE.md` | Step-by-step demonstration script for the evaluation. |
| `README.md`, `INSTALLATION_GUIDE.md`, `DEVELOPMENT_PLAN.md`, `START_HERE.txt` (project root) | Project overview, Windows installation guide, analysis of the original prototype and development plan, one-page quick start. |

## 2. Before submitting — fill in the placeholders

The report and the slides never invent personal or institutional details. Replace every highlighted
placeholder (yellow in Word) — use **Home → Replace** (Ctrl + H) in Word / PowerPoint, then remove the highlight:

`[STUDENT NAME]`, `[STUDENT NAME(S)]`, `[ROLL NUMBER]`, `[ROLL NO.]`, `[GUIDE NAME]`, `[GUIDE DESIGNATION]`,
`[DEPARTMENT]`, `[HEAD OF DEPARTMENT]`, `[PRINCIPAL / DEAN]`, `[EXTERNAL EXAMINER]`, `[INSTITUTION NAME]`,
`[INSTITUTION]`, `[INSTITUTION LOGO]`, `[UNIVERSITY]`, `[ACADEMIC YEAR]`, `[PLACE]`, `[DATE OF SUBMISSION]`.

Also:

* **Table of contents (Word):** Word offers to update the fields (table of contents, lists of figures and
  tables) when the file is opened — accept. If page numbers look outdated after editing, right-click the
  table → **Update Field → Update entire table**.
* **Document properties:** the author is set to `[STUDENT NAME]` — change it in *File → Info → Properties*
  (Word and PowerPoint).
* **Windows checks:** section 21.7 of the report lists the manual checks to run once on the Windows laptop
  (`.bat` scripts, Npcap live capture). They are marked *Pending* — run them and update the table before
  submitting.
* **PDF after editing:** after filling in the placeholders in Word, create the final PDF with
  *File → Save As → PDF*.
* **Fonts:** the slides use Segoe UI (standard on Windows); the report uses Times New Roman.

## 3. Report structure (chapter list)

Front matter: Cover · Certificate · Declaration · Acknowledgement · Abstract · Table of Contents · List of Figures ·
List of Tables.
Chapters: 1 Introduction · 2 Problem Statement · 3 Objectives · 4 Existing System · 5 Limitations of Existing System ·
6 Proposed System · 7 System Requirements · 8 Software Requirements · 9 Hardware Requirements · 10 Technology Stack ·
11 System Architecture · 12 Data Flow Diagram · 13 Use Case Diagram · 14 UML Diagrams · 15 Database Design ·
16 Module Description · 17 Algorithms · 18 Threat Detection Methodology · 19 Implementation · 20 Screenshots ·
21 Testing and Test Cases · 22 Results · 23 Limitations · 24 Future Scope · 25 Conclusion · 26 References.
