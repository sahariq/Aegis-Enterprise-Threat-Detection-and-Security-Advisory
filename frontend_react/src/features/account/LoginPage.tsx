import { useEffect, useState, type FormEvent } from "react";
import { Link, useLocation, useNavigate } from "react-router-dom";
import { getJson } from "../../api/http";
import { useAuth } from "../../context/AuthContext";
import { EntryLayout } from "./EntryLayout";
import { PasswordInput } from "./PasswordInput";

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const [signupOpen, setSignupOpen] = useState(false);

  useEffect(() => {
    getJson<{ signup_open: boolean }>("/api/auth/status")
      .then((status) => setSignupOpen(status.signup_open))
      .catch(() => setSignupOpen(false));
  }, []);

  const submit = async (event: FormEvent) => {
    event.preventDefault();
    setError("");
    setBusy(true);
    try {
      await login(email, password);
      navigate(location.state?.from?.pathname ?? "/dashboard", { replace: true });
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : "Could not log in");
      setBusy(false);
    }
  };

  return (
    <EntryLayout title="See what is moving through your network">
      <form className="entry-form" onSubmit={submit}>
        <div className="field">
          <label htmlFor="email">Email</label>
          <input id="email" className="input" type="email" autoComplete="email" required value={email} onChange={(event) => setEmail(event.target.value)} />
        </div>
        <div className="field">
          <label htmlFor="password">Password</label>
          <PasswordInput id="password" autoComplete="current-password" required value={password} onChange={(event) => setPassword(event.target.value)} />
        </div>
        {error && <p className="notice notice--danger" role="alert">{error}</p>}
        <button className="button" disabled={busy}>{busy ? "Logging in" : "Log in"}</button>
        {signupOpen && <p>New here? <Link to="/signup">Create an account</Link></p>}
      </form>
    </EntryLayout>
  );
}
