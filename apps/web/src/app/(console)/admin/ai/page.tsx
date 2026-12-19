"use client";

import { useState, type FormEvent } from "react";
import { Card, Notice, PageHeader, errText } from "@/components/ui";
import { api, useApi } from "@/lib/api";
import { isAdmin, useMe } from "@/lib/session";

const providers = {
  none: "Disabled",
  local: "Local · 127.0.0.1:8080",
  xai: "xAI · api.x.ai",
  openai: "OpenAI · api.openai.com",
  anthropic: "Anthropic · api.anthropic.com",
};
type Provider = keyof typeof providers;
type Settings = {
  provider: Provider;
  model: string;
  key_configured: boolean;
  encryption_available: boolean;
};

export default function AISettings() {
  const enabled = isAdmin(useMe());
  const q = useApi<Settings>(enabled ? "/admin/ai" : null);
  const [next, choose] = useState<Provider>("none");
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState("");
  const [saved, setSaved] = useState(false);
  const hosted = next !== "none" && next !== "local";
  if (!enabled)
    return <Notice tone="warn">Administrator access required.</Notice>;
  async function save(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const form = e.currentTarget;
    const data = new FormData(form);
    const key = form.elements.namedItem("api_key") as HTMLInputElement | null;
    if (key) key.value = "";
    setSaving(true);
    setError("");
    setSaved(false);
    try {
      await api.post("/admin/ai", {
        provider: next,
        model: data.get("model") || "",
        api_key: data.get("api_key") || null,
      });
      form.reset();
      choose("none");
      q.reload();
      setSaved(true);
    } catch (e) {
      setError(errText(e));
    } finally {
      setSaving(false);
    }
  }
  return (
    <div className="stack">
      <PageHeader
        title="AI providers"
        eyebrow="Administration"
        sub="Case search works offline. Only the creator of a case can authorize a single suggestion for that case."
      />
      <Card title="Current provider">
        {q.error && (
          <Notice tone="danger">
            {errText(q.error)}. You can reset the configuration below.
          </Notice>
        )}
        {q.data && (
          <div className="stack-sm">
            <strong>
              {providers[q.data.provider]} {q.data.model}
            </strong>
            <p>
              Encrypted credential · {q.data.key_configured ? "Stored" : "None"}
            </p>
            {!q.data.encryption_available && (
              <Notice tone="warn">
                Configure the server encryption key before saving a provider.
              </Notice>
            )}
          </div>
        )}
      </Card>
      <Card
        title="Replace configuration"
        hint="Saving replaces the previous settings. Choose Disabled to remove the stored credential."
      >
        <form onSubmit={save}>
          <fieldset
            className="stack"
            disabled={saving || q.loading}
            style={{ border: 0, minWidth: 0 }}
          >
            <label>
              AI provider
              <select
                className="select"
                value={next}
                onChange={(e) => {
                  choose(e.target.value as Provider);
                  setSaved(false);
                  setError("");
                }}
              >
                {Object.entries(providers).map(([id, name]) => (
                  <option key={id} value={id}>
                    {name}
                  </option>
                ))}
              </select>
            </label>
            {next !== "none" && (
              <label>
                Model identifier
                <input
                  key={next}
                  className="input"
                  required
                  autoComplete="off"
                  name="model"
                  maxLength={96}
                />
              </label>
            )}
            {hosted && (
              <>
                <label>
                  New API key
                  <input
                    key={next}
                    className="input"
                    name="api_key"
                    required
                    type="password"
                    autoComplete="new-password"
                    minLength={8}
                    maxLength={4096}
                  />
                </label>
                <Notice tone="warn">
                  An authorized request sends record categories, severity bands
                  and registered specialist IDs to {providers[next]}. No raw
                  files or case text are included. Provider fees and retention
                  rules may apply.
                </Notice>
              </>
            )}
            <label className="checkbox">
              <input type="checkbox" required key={"confirm-" + next} />I
              approve replacing the provider settings for this deployment.
            </label>
            <button
              className="btn btn-primary"
              disabled={next !== "none" && !q.data?.encryption_available}
            >
              {next === "none" ? "Disable model access" : "Save provider"}
            </button>
          </fieldset>
        </form>
        {saved && <Notice tone="info">Provider settings saved.</Notice>}
        {error && <Notice tone="danger">{error}</Notice>}
      </Card>
    </div>
  );
}
