# Diagrams

The five-stage overview (Observe → Attribute → Decide → Remediate → Verify, page 1 of the statement) and Figures 8-11 (Part II) are Excalidraw drawings. Figures 1-7 (Part I) are embedded in the statement.

| File | Use |
|---|---|
| `src/five-stages.excalidraw`, `src/fig8.excalidraw` … `fig11` | Editable sources. Open at https://excalidraw.com (menu → Open) |
| `png/*.png` | The rendered images embedded in the statement |
| `diagrams.js` | The same figures as Excalidraw element skeletons (source of truth for re-rendering) |
| `render.js`, `index.html`, `package.json` | Re-render pipeline: Excalidraw's own exporter running in headless Chromium |

```bash
cd diagrams
npm install
npx playwright install chromium     # skip if Chromium is already available
python3 -m http.server 8765 &       # index.html loads the library from node_modules
npm run render                      # writes png/ and src/
```
