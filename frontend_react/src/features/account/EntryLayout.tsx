import type { ReactNode } from "react";
import "./account.css";

export function EntryLayout({ title, children }: { title: string; children: ReactNode }) {
  return (
    <main className="entry">
      <p className="entry-brand">Aegis</p>
      <div className="entry-body">
        <h1>{title}</h1>
        {children}
      </div>
      <svg className="entry-water" viewBox="0 0 1000 300" preserveAspectRatio="none" aria-hidden="true">
        <path fill="var(--depth-1)" d="M0 120C130 40 220 70 340 110S560 190 690 90 900 10 1000 60V300H0Z" />
        <path fill="var(--depth-2)" d="M0 190C150 110 240 130 350 170S570 230 700 150 900 80 1000 130V300H0Z" />
        <path fill="var(--depth-3)" d="M0 250C150 190 250 200 360 225S590 270 710 205 900 160 1000 195V300H0Z" />
        <path fill="var(--danger-tint)" d="M640 300C680 300 690 196 722 190S760 300 806 300Z" />
        <path fill="var(--danger-fill)" d="M672 300C698 300 704 238 722 234S744 300 772 300Z" />
      </svg>
    </main>
  );
}
