import { Link } from "react-router-dom";
import { EntryLayout } from "./EntryLayout";

export default function NotFoundPage() {
  return (
    <EntryLayout title="Nothing charted here">
      <p>This address does not match any page in Aegis. <Link to="/dashboard">Go to the overview</Link></p>
    </EntryLayout>
  );
}
