import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import type { ChatMessage } from "../../context/ChatContext";
import { formatClock } from "../../lib/format";
import { Severity } from "../../ui/Severity";
import { Inline, Prose } from "./Prose";
import { useAssistant } from "./useAssistant";

export const STARTERS = [
  "Analyse the latest threats from my IDS logs",
  "What are the response steps for a suspected breach?",
  "Check my setup against NIST CSF",
  "How do I scan for vulnerabilities?",
  "Analyse my latest scan results",
];

type Assistant = ReturnType<typeof useAssistant>;

function Reference({ text }: { text: string }) {
  return <li>{/^https?:\/\//.test(text) ? <Inline text={text} /> : text}</li>;
}

function Answer({ message, assistant }: { message: ChatMessage; assistant: Assistant }) {
  const [copied, setCopied] = useState(false);
  const { send, retry, sending } = assistant;

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(message.content);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  };

  if (message.failed) {
    return (
      <div className="asst-answer asst-failed" role="alert">
        <p>{message.content}</p>
        <button type="button" className="button" disabled={sending} onClick={() => message.id && retry(message.id)}>Retry</button>
      </div>
    );
  }

  return (
    <div className="asst-answer">
      <p className="asst-meta soft">
        <span>{formatClock(message.timestamp)}</span>
        {message.threatLevel && <span>Threat level <Severity level={message.threatLevel} /></span>}
      </p>
      <div className="asst-prose"><Prose text={message.content} /></div>
      {!!message.suggestions?.length && (
        <div className="asst-follow">
          <p className="soft">Ask next</p>
          <ul>
            {message.suggestions.map((text) => (
              <li key={text}><button type="button" className="link-button" disabled={sending} onClick={() => void send(text)}>{text}</button></li>
            ))}
          </ul>
        </div>
      )}
      {!!message.references?.length && (
        <div className="asst-refs">
          <p className="soft">References</p>
          <ul>{message.references.map((ref) => <Reference key={ref} text={ref} />)}</ul>
        </div>
      )}
      <p className="asst-tools">
        <button type="button" className="link-button" onClick={copy}>Copy answer</button>
        <span className="soft" role="status">{copied ? "Copied" : ""}</span>
      </p>
    </div>
  );
}

export function Composer({ assistant, id }: { assistant: Assistant; id?: string }) {
  const [text, setText] = useState("");
  const field = useRef<HTMLTextAreaElement>(null);
  const { send, sending } = assistant;

  useEffect(() => {
    const el = field.current;
    if (!el) return;
    el.style.height = "auto";
    el.style.height = `${el.scrollHeight + el.offsetHeight - el.clientHeight}px`;
  }, [text]);

  const submit = () => {
    if (!text.trim() || sending) return;
    void send(text);
    setText("");
  };

  const onKey = (event: KeyboardEvent) => {
    if (event.key === "Enter" && !event.shiftKey && !event.nativeEvent.isComposing) {
      event.preventDefault();
      submit();
    }
  };

  return (
    <form className="asst-composer" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      <textarea
        id={id}
        ref={field}
        className="input"
        rows={1}
        value={text}
        aria-label="Your question"
        placeholder="Ask about threats or scans"
        onChange={(e) => setText(e.target.value)}
        onKeyDown={onKey}
      />
      <button type="submit" className="button" disabled={!text.trim() || sending}>Send</button>
      <p className="soft asst-hint">Enter sends. Shift and Enter add a line.</p>
    </form>
  );
}

export function Conversation({ assistant, level = 1, composerId }: { assistant: Assistant; level?: 1 | 2; composerId?: string }) {
  const { messages, send, sending } = assistant;
  const end = useRef<HTMLDivElement>(null);
  const Heading = level === 1 ? "h1" : "h2";

  useEffect(() => {
    if (messages.length) end.current?.scrollIntoView({ block: "end", behavior: "smooth" });
  }, [messages.length, sending]);

  return (
    <div className="asst-conversation">
      <div className="asst-log">
        {messages.length === 0 ? (
          <section className="asst-empty">
            <Heading className="asst-title">What do you need to know?</Heading>
            <ul>
              {STARTERS.map((text) => (
                <li key={text}><button type="button" className="link-button narrow" disabled={sending} onClick={() => void send(text)}>{text}</button></li>
              ))}
            </ul>
          </section>
        ) : (
          <>
            <Heading className="visually-hidden">Conversation</Heading>
            {messages.map((message, index) =>
              message.type === "user" ? (
                <p key={message.id ?? index} className="asst-question narrow">{message.content}</p>
              ) : (
                <Answer key={message.id ?? index} message={message} assistant={assistant} />
              ),
            )}
          </>
        )}
        <p className="soft asst-wait" aria-live="polite">{sending ? "Aegis is working on your question." : ""}</p>
        <div ref={end} />
      </div>
      <Composer assistant={assistant} id={composerId} />
    </div>
  );
}
