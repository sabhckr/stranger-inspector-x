import { createContext, useContext, type ReactNode } from "react";
import type { Project } from "./api";
import { usePersistentState, useQuery } from "./hooks";

interface Ctx {
  projectId: string | null;
  setProjectId: (id: string | null) => void;
  projects: Project[] | undefined;
  refetchProjects: () => void;
}
const ProjectCtx = createContext<Ctx>({ projectId: null, setProjectId: () => {}, projects: undefined, refetchProjects: () => {} });

export function ProjectProvider({ children }: { children: ReactNode }) {
  const [projectId, setProjectId] = usePersistentState<string | null>("project", null);
  const q = useQuery<Project[]>("/api/projects");
  const valid = q.data?.some((p) => p.id === projectId) ? projectId : (q.data?.[0]?.id ?? null);
  return (
    <ProjectCtx.Provider value={{ projectId: valid, setProjectId, projects: q.data, refetchProjects: q.refetch }}>
      {children}
    </ProjectCtx.Provider>
  );
}

export const useProject = () => useContext(ProjectCtx);
