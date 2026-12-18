# Aegis interface

Aegis is drawn like a nautical chart: dense, safety-critical information that is read under pressure, without boxes.

## Rules

- **Colour means something.** Blue depth tints show volume or magnitude, buff means caution, magenta means attack or danger and nothing else. There is no green: normal is simply water. Use only the variables in `src/styles/tokens.css`, so day and night both work.
- **No containers.** No cards, panels with borders, shadows, gradients, glows, pills, badges or side accent lines. Group with space, alignment and type. A full tint field is allowed only when the tint itself carries data.
- **No icons.** Words are clearer. Draw a graphic only when it shows data.
- **Type does the structure.** Sofia Sans for text, Sofia Sans Condensed (`.narrow`, headings) for headings and large figures. No monospace, no all-caps labels, no small label above a heading. Nothing smaller than `--text-s`.
- **Pages open with a sentence** computed from real data that says what matters now, not with a row of statistics.
- **Never invent data.** If the server does not provide a number, do not show one. Empty and failed states say what to do next.
- **Copy** is plain, sentence case, and short. Buttons say what happens ("Block 10.0.1.4"). No middle dots, arrows or em dashes as separators.
- **Motion** only answers an action.
- Works from 360px wide, by keyboard, and with reduced motion.

## Structure

`src/ui` holds shared pieces, `src/features/<module>` holds each module with its own CSS file, `src/lib` holds formatting and names. Class names in a module start with the module's prefix. Keep components small and comments rare.
