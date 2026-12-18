import { useState, type FormEvent } from "react";
import { Link, useNavigate } from "react-router-dom";
import { useAuth } from "../../context/AuthContext";
import { EntryLayout } from "./EntryLayout";
import { PasswordInput } from "./PasswordInput";

const MIN_PASSWORD_LENGTH = 8;

export default function SignUpPage() {
  const { register } = useAuth();
  const navigate = useNavigate();
  const [name, setName] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [repeated, setRepeated] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    if (password !== repeated) {
      setError("The two passwords are different");
      return;
    }
    setError("");
    setBusy(true);
    try {
      await register(name, email, password);
      navigate("/dashboard", { replace: true });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not create the account");
      setBusy(false);
    }
  };

  return (
    <EntryLayout title="Set up your watch">
      <form className="entry-form" onSubmit={submit}>
        <div className="field">
          <label htmlFor="name">Name</label>
          <input id="name" className="input" autoComplete="name" required value={name} onChange={(event) => setName(event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="email">Email</label>
          <input id="email" className="input" type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="password">Password</label>
          <PasswordInput id="password" autoComplete="new-password" minLength={MIN_PASSWORD_LENGTH} aria-describedby="password-hint" required value={password} onChange={(event) => setPassword(event.target.value)} />
          <span id="password-hint" className="soft">At least {MIN_PASSWORD_LENGTH} characters</span>
        </div>
        <div className="field">
          <label htmlFor="repeated">Repeat password</label>
          <PasswordInput id="repeated" autoComplete="new-password" required value={repeated} onChange={(event) => setRepeated(event.target.value)} />
        </div>
        {error && <p className="notice notice--danger" role="alert">{error}</p>}
        <button className="button" disabled={busy}>{busy ? "Creating account" : "Create account"}</button>
        <p>Already have an account? <Link to="/login">Log in</Link></p>
      </form>
    </EntryLayout>
  );
}
