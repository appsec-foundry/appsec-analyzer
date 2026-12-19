---
reason: The exported data flow and abuse case SVGs were text lists that needed the report to make sense. The user approved mockups of a vertical data flow with route, functions, code lines and fix, and of an abuse case as a sequence of attacker actions between parties, and asked for both to be built.
affected_ids: [REQ-014]
compatibility: Saved results gain two optional details, the cited code lines with their functions for each finding and an action with its two parties and a reason for each checked abuse case step; older results stay valid and export with file and line instead. The abuse-case verification answer gains required fields, so a resumed assessment repeats abuse-case checks accepted under the previous request. Diagram file names, element IDs of data flow steps and connections, and the other export formats are unchanged; abuse case diagrams no longer have connections between steps, because each step is an arrow between parties.
verification: Offline tests cover the new data flow and abuse case diagrams, results without the new details, model text kept inert, the recorded code lines and functions including secret lines, paths outside the repository and multi-repository locations, the abuse-case fields reaching the validated model, and the order of the assessment's enrichment steps. Diagrams of the recorded Juice Shop result were rendered and checked by eye. Ruff and the specification gate run against the base commit. No live model call was made.
---

# Make exported diagrams understandable on their own

The SVG export drew each data flow and abuse case as a list of labelled steps. An abuse case showed step verdicts and file locations but not who does what, and a data flow showed locations without the code at them. Readers needed the report beside the diagram.

## Change

- A data flow reads from top to bottom: entry route with method and parameter, the trust boundary, a frame for the function, the code lines of input, safeguard and vulnerable code with the attacker-controlled value underlined, the reason the safeguard fails and the finding's fix.
- An abuse case is a sequence diagram: the attacker and the parts of the system involved are columns, each checked step is an arrow labelled with the attacker's action, and the box beside it gives the step's result, the finding behind it, the reason an open step is open and the fix that breaks the chain.
- The assessment records the cited code line and enclosing function of each data flow location without a model, after the YAML is built and before the secret mask runs. The abuse-case verification returns a short action and the two parties of each step.

## Risks and decisions

- **Source code in results.** Saved YAML and exported SVGs now contain code lines; the report already showed code excerpts. Lines the secret scan flags and all lines of findings about stored secrets keep no code. Multi-repository locations keep none, because the recorder reads only the single repository root.
- **Model output.** The abuse-case verifier returns three short labels per step. This adds a few tokens per case and no model calls. The labels are model text: they are stored as one line of plain text, bounded in length, and kept only for checked steps.
- **Resume.** The changed verification request means accepted abuse-case checks of an interrupted older run are repeated on `--resume`.
- **Route match.** A finding without a recorded route is placed behind the route whose recorded handler starts nearest above its input in the same file. The diagram says that the route was matched this way.
- **Safeguard placement.** A safeguard appears as a step of the flow only where its line lies between the input and the affected code in the same file; elsewhere it stays a note at the affected code, as the existing rule requires.
- The user approved the REQ-014 wording and chose the full variant with actions from the model over a variant that labels steps with finding titles only.
- One-step business cases whose step is a check question remain as they are; improving their analysis is a separate change.
