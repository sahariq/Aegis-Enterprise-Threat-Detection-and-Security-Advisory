# Aegis interface

Aegis is drawn like a nautical chart: dense, safety-critical information that is read under pressure, without boxes.

## Rules

- **Colour means something.** Severity is red for critical, orange for high, yellow for medium and green for low or normal. Blue depth tints show volume or magnitude. Use only the variables in `src/styles/tokens.css`: the plain name for text, `-tint` behind text and `-fill` for marks in charts.
- **Few containers.** Use `.panel` for the main work areas of a page: a flat surface with no border, shadow or side line. Never nest panels, and never put a single number in one. Headlines, forms in prose and reading text stay open on the page. The only tag is severity.
- **No icons.** Words are clearer. Draw a graphic only when it shows data.
- **Type does the structure.** Sofia Sans for text, Sofia Sans Condensed (`.narrow`, headings) for headings and large figures. No monospace, no all-caps labels, no small label above a heading. Nothing smaller than `--text-s`.
- **Pages open with a sentence** computed from real data that says what matters now, not with a row of statistics.
- **Never invent data.** If the server does not provide a number, do not show one. Empty and failed states say what to do next.
- **Copy** is plain, sentence case, and short. Buttons say what happens ("Block 10.0.1.4"). No middle dots, arrows or em dashes as separators.
- **Motion** only answers an action.
- Works from 360px wide, by keyboard, and with reduced motion.

## Structure

`src/ui` holds shared pieces, `src/features/<module>` holds each module with its own CSS file, `src/lib` holds formatting and names. Class names in a module start with the module's prefix. Keep components small and comments rare.
