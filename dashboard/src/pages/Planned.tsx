import { PhaseNotice } from "../components/ui";

const TEXT = {
  ai: {
    title: "AI Investigator", phase: 10,
    body: "A provider-independent assistant that explains and correlates stored evidence. Every answer must cite evidence ids, which the controller validates; it can never change a finding's status. The platform works fully without it.",
  },
  reports: {
    title: "Reports", phase: 11,
    body: "HTML, PDF and JSON technical and executive reports generated from findings, verification records and evidence hashes, themselves stored as hashed evidence.",
  },
} as const;

export function Planned({ which }: { which: keyof typeof TEXT }) {
  const t = TEXT[which];
  return (
    <>
      <div className="page-head"><div><h1>{t.title}</h1></div></div>
      <PhaseNotice phase={t.phase} title={t.title}>{t.body}</PhaseNotice>
    </>
  );
}
