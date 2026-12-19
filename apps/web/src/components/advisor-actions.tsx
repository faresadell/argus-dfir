"use client";

import Link from "next/link";
import { useState, type FormEvent } from "react";
import { api, useApi } from "@/lib/api";
import { Modal, Notice, errText } from "@/components/ui";
import type { Endpoint, CollectionProfile, EngineRequest } from "@/lib/types";

export type Proposal = {
  title: string;
  reason?: string;
  library_id?: string;
  profile_id?: string;
  playbook_id?: string;
  matched_categories?: string[];
  approval_steps?: string[];
  csv?: string;
};

function EndpointFields({ profileId }: { profileId: string }) {
  const endpoints = useApi<Endpoint[]>("/endpoints");
  const profiles = useApi<CollectionProfile[]>("/collection-profiles");
  const profile = profiles.data?.find((p) => p.id === profileId);
  const choices = (endpoints.data || []).filter(
    (e) => e.status !== "revoked" && e.os === profile?.platform,
  );
  if (!profile || !choices.length)
    return (
      <Notice tone="warn">
        A compatible enrolled endpoint and a current profile are required.{" "}
        <Link href="/endpoints">Review endpoints</Link>
      </Notice>
    );
  return (
    <>
      <Notice tone="warn">
        {profile.requires_approval
          ? "Requires a separate approver."
          : "The endpoint may start collecting immediately."}{" "}
        {profile.privacy_note}
      </Notice>
      <p className="small">
        {profile.description} · Up to {profile.max_files} files ·{" "}
        {profile.max_total_bytes} bytes
      </p>
      <label>
        Enrolled endpoint
        <select required className="select" name="endpoint_id" defaultValue="">
          <option value="">Choose endpoint</option>
          {choices.map((e) => (
            <option key={e.id} value={e.id}>
              {e.hostname} · {e.id} · {e.status}
            </option>
          ))}
        </select>
      </label>
      <label>
        Collection reason
        <input className="input" required name="reason" maxLength={500} />
      </label>
      <button className="btn btn-primary">Submit collection request</button>
    </>
  );
}

export function AdvisorAction({
  proposal: p,
  req,
}: {
  proposal: Proposal;
  req: EngineRequest;
}) {
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [done, setDone] = useState<{ href: string; label: string }>();
  const [incident, setIncident] = useState("");
  const action = p.library_id
    ? "Create hunt"
    : p.profile_id
      ? "Request collection"
      : p.playbook_id
        ? "Open incident and apply playbook"
        : "Import IOC set";
  const base = "/cases/" + req.case_id;
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (busy || done) return;
    const data = new FormData(e.currentTarget);
    setBusy(true);
    setError("");
    try {
      if (p.library_id) {
        const h = await api.post<{ id: string }>(base + "/hunts", {
          kind: "library",
          library_id: p.library_id,
          title: p.title,
          hypothesis: "Review proposed after investigation " + req.id,
        });
        setDone({ href: "/hunts/" + h.id, label: "Open new hunt" });
      } else if (p.playbook_id) {
        let id = incident;
        if (!id) {
          const inc = await api.post<{ id: string }>(base + "/incidents", {
            title: data.get("title"),
            category: data.get("category"),
            severity: data.get("severity"),
            priority: data.get("priority"),
            summary: "Examiner opened from investigation " + req.id,
          });
          id = inc.id;
          setIncident(id);
        }
        await api.post("/incidents/" + id + "/playbooks", {
          playbook_id: p.playbook_id,
        });
        setDone({
          href: "/incidents/" + id,
          label: "Open incident with playbook",
        });
      } else if (p.profile_id) {
        const c = await api.post<{ state: string }>(base + "/collections", {
          profile_id: p.profile_id,
          endpoint_id: data.get("endpoint_id"),
          reason: data.get("reason"),
        });
        setDone({ href: "/endpoints", label: "Collection · " + c.state });
      } else if (p.csv) {
        const set = await api.post<{ id: string }>(base + "/ioc-sets", {
          name: data.get("title"),
          format: "csv",
          content: p.csv,
        });
        setDone({
          href: "/hunts",
          label: "Imported IOC set " + set.id.slice(0, 8),
        });
      }
      setOpen(false);
    } catch (x) {
      setError(errText(x));
    } finally {
      setBusy(false);
    }
  }
  if (done)
    return (
      <Link className="btn btn-sm" href={done.href}>
        {done.label}
      </Link>
    );
  return (
    <>
      <button className="btn btn-sm" onClick={() => setOpen(true)}>
        {incident ? "Retry playbook application" : action}
      </button>
      {open && (
        <Modal
          open={open}
          onClose={() => {
            if (!busy) setOpen(false);
          }}
          title={action}
        >
          {open && (
            <form onSubmit={submit}>
              <fieldset
                className="stack"
                disabled={busy}
                style={{ border: 0, minWidth: 0, padding: 0 }}
              >
                <strong>{p.title}</strong>
                <p className="small break">
                  Case {req.case_id} · Investigation {req.id}
                </p>
                {error && (
                  <Notice tone="danger">
                    {error} Check existing records before retrying.
                  </Notice>
                )}
                {p.library_id && (
                  <p>
                    The hunt is created as a draft. Run it separately after
                    reviewing its scope.
                  </p>
                )}
                {p.playbook_id && !incident && (
                  <>
                    <label>
                      Incident title
                      <input
                        required
                        className="input"
                        name="title"
                        defaultValue={p.title}
                        maxLength={200}
                      />
                    </label>
                    <label>
                      Category
                      <select required className="select" name="category">
                        {p.matched_categories?.map((c) => (
                          <option key={c}>{c}</option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Severity
                      <select
                        required
                        className="select"
                        name="severity"
                        defaultValue=""
                      >
                        <option value="">Choose severity</option>
                        {["low", "medium", "high", "critical"].map((c) => (
                          <option key={c}>{c}</option>
                        ))}
                      </select>
                    </label>
                    <label>
                      Priority
                      <select
                        required
                        className="select"
                        name="priority"
                        defaultValue=""
                      >
                        <option value="">Choose priority</option>
                        {["p1", "p2", "p3", "p4"].map((c) => (
                          <option key={c}>{c}</option>
                        ))}
                      </select>
                    </label>
                    <p>
                      {p.approval_steps?.length || 0} steps require approval.
                      Applying the playbook creates tasks.
                    </p>
                  </>
                )}
                {incident && (
                  <Link href={"/incidents/" + incident}>
                    Incident already created · open incident
                  </Link>
                )}
                {p.csv && (
                  <>
                    <label>
                      IOC set name
                      <input
                        className="input"
                        name="title"
                        required
                        defaultValue={"Investigation " + req.id.slice(0, 8)}
                        maxLength={200}
                      />
                    </label>
                    <details>
                      <summary>Review CSV</summary>
                      <pre style={{ overflow: "auto", maxHeight: 180 }}>
                        {p.csv}
                      </pre>
                    </details>
                  </>
                )}
                {p.profile_id ? (
                  <EndpointFields profileId={p.profile_id} />
                ) : (
                  <button className="btn btn-primary">
                    {incident
                      ? "Apply playbook to existing incident"
                      : "Confirm · " + action}
                  </button>
                )}
              </fieldset>
            </form>
          )}
        </Modal>
      )}
    </>
  );
}
