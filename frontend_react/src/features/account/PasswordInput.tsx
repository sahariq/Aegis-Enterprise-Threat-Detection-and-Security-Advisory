import { useState, type InputHTMLAttributes } from "react";

export function PasswordInput(props: InputHTMLAttributes<HTMLInputElement>) {
  const [shown, setShown] = useState(false);
  return (
    <div className="password">
      <input {...props} className="input" type={shown ? "text" : "password"} />
      <button type="button" className="link-button" onClick={() => setShown(!shown)} aria-label={shown ? "Hide password" : "Show password"}>
        {shown ? "Hide" : "Show"}
      </button>
    </div>
  );
}
