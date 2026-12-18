const EVENT = "aegis:ask";

/** Opens the Ask panel on the current page. With a question, sends it straight away. */
export function ask(question?: string) {
  window.dispatchEvent(new CustomEvent(EVENT, { detail: question }));
}

export function onAsk(handler: (question?: string) => void): () => void {
  const listener = (event: Event) => handler((event as CustomEvent<string | undefined>).detail);
  window.addEventListener(EVENT, listener);
  return () => window.removeEventListener(EVENT, listener);
}
