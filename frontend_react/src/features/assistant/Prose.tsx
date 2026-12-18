import { Fragment, type ReactNode } from "react";

type Block = { kind: "p" | "h" | "ul" | "ol"; lines: string[] };

const HEADING = /^#{1,6}\s+(.*)$/;
const BULLET = /^\s*[-*\u2022]\s+(.*)$/;
const NUMBER = /^\s*\d+[.)]\s+(.*)$/;
const INLINE = /(\*\*[^*]+\*\*|`[^`]+`|\[[^\]]+\]\(https?:\/\/[^\s)]+\)|https?:\/\/[^\s<>"]+)/g;

function blocks(text: string): Block[] {
  const out: Block[] = [];
  let open: Block | null = null;
  for (const raw of text.replace(/\r/g, "").split("\n")) {
    const line = raw.trimEnd();
    if (!line.trim()) { open = null; continue; }
    const heading = HEADING.exec(line);
    const bullet = BULLET.exec(line);
    const number = NUMBER.exec(line);
    if (heading) { out.push({ kind: "h", lines: [heading[1]] }); open = null; }
    else if (bullet || number) {
      const kind = bullet ? "ul" : "ol";
      const item = (bullet ?? number)![1];
      if (open && open.kind === kind) open.lines.push(item);
      else { open = { kind, lines: [item] }; out.push(open); }
    } else if (open && open.kind !== "p" && /^\s/.test(raw)) {
      open.lines[open.lines.length - 1] += ` ${line.trim()}`;
    } else if (open && open.kind === "p") open.lines.push(line.trim());
    else { open = { kind: "p", lines: [line.trim()] }; out.push(open); }
  }
  return out;
}

function Link({ href, children }: { href: string; children: ReactNode }) {
  return <a href={href} target="_blank" rel="noopener noreferrer">{children}</a>;
}

export function Inline({ text }: { text: string }) {
  const parts = text.split(INLINE);
  return (
    <>
      {parts.map((part, index) => {
        if (index % 2 === 0) return <Fragment key={index}>{part}</Fragment>;
        if (part.startsWith("**")) return <strong key={index}>{part.slice(2, -2)}</strong>;
        if (part.startsWith("`")) return <code key={index}>{part.slice(1, -1)}</code>;
        if (part.startsWith("[")) {
          const split = part.indexOf("](");
          return <Link key={index} href={part.slice(split + 2, -1)}>{part.slice(1, split)}</Link>;
        }
        const url = part.replace(/[.,;:!?)]+$/, "");
        return <Fragment key={index}><Link href={url}>{url}</Link>{part.slice(url.length)}</Fragment>;
      })}
    </>
  );
}

export function Prose({ text }: { text: string }) {
  return (
    <>
      {blocks(text).map((block, index) => {
        if (block.kind === "h") return <h3 key={index}><Inline text={block.lines[0]} /></h3>;
        if (block.kind === "p") return <p key={index}><Inline text={block.lines.join(" ")} /></p>;
        const items = block.lines.map((line, i) => <li key={i}><Inline text={line} /></li>);
        return block.kind === "ul" ? <ul key={index}>{items}</ul> : <ol key={index}>{items}</ol>;
      })}
    </>
  );
}
