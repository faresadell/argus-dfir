"use client";

import { useRouter } from "next/navigation";
import { useState, type FormEvent } from "react";
import { Plus } from "lucide-react";
import { Modal, errText, useToast } from "@/components/ui";
import { api } from "@/lib/api";
import type { CaseDetail } from "@/lib/types";

export function NewCaseDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const toast = useToast();
  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) {
      setError("A case name is required.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      const c = await api.post<CaseDetail>("/cases", { name: name.trim(), description });
      toast("ok", `Case "${c.name}" created`);
      onClose();
      router.push(`/cases/${c.id}`);
    } catch (err) {
      setError(errText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="New case"
      footer={
        <>
          <button className="btn" onClick={onClose} type="button">
            Cancel
          </button>
          <button className="btn btn-primary" form="new-case" type="submit" disabled={busy}>
            {busy ? <span className="spinner" /> : <Plus size={15} />} Create case
          </button>
        </>
      }
    >
      <form id="new-case" onSubmit={submit} className="stack">
        <div className="field">
          <label htmlFor="case-name">Case name</label>
          <input id="case-name" className="input" value={name} maxLength={200} onChange={(e) => setName(e.target.value)} placeholder="e.g. INC-2025-0142 — Suspected SSH compromise" aria-invalid={!!error && !name.trim()} autoFocus />
          <span className="help">Use your organisation&apos;s incident or matter reference. You can rename it later; renames are kept in the case history.</span>
        </div>
        <div className="field">
          <label htmlFor="case-desc">Description</label>
          <textarea id="case-desc" className="textarea" value={description} maxLength={5000} onChange={(e) => setDescription(e.target.value)} placeholder="Scope, legal authority, requesting party, key questions…" />
        </div>
        <p className="small faint">You become the first member of the case. Members can be added from the case overview.</p>
        {error && <div className="form-error">{error}</div>}
      </form>
    </Modal>
  );
}

