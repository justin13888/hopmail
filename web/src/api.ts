// Typed access to the queue's API. The types come from openapi/public.openapi.json (`pnpm gen`).
import createClient from "openapi-fetch";
import type { components, paths } from "./api.gen";

export const api = createClient<paths>({ baseUrl: "" });

export type Me = components["schemas"]["Me"];
export type TokenInfo = components["schemas"]["TokenInfo"];
export type QueueStatus = components["schemas"]["QueueStatus"];
export type UserInfo = components["schemas"]["UserInfo"];

/** Raised when the session is gone, so the shell can show the sign-in screen. */
export class SignedOut extends Error {}

/**
 * Unwraps an openapi-fetch result, turning a 401 into `SignedOut`. A `204` has no data, and is a
 * success all the same.
 */
export async function call<T>(
  p: Promise<{ data?: T; error?: unknown; response: Response }>,
): Promise<T> {
  const { data, error, response } = await p;
  if (response.status === 401) throw new SignedOut();
  if (!response.ok || error !== undefined) {
    const detail = (error as { title?: string; detail?: string } | undefined) ?? {};
    throw new Error(detail.detail ?? detail.title ?? `HTTP ${response.status}`);
  }
  return data as T;
}

/**
 * A MaskedEmail, as the relay returns it. Notes are sealed, so never shown. The relay doesn't keep
 * addresses: `email` is set only on the reply to a create, and `sealedEmail` (sealed to the
 * owner's account key) is what a list carries.
 */
export interface MaskedEmail {
  id: string;
  email: string | null;
  sealedEmail: string | null;
  state: AliasState;
  createdAt: string;
  createdBy: string;
  /** Chosen rather than generated: counts toward `Me.chosenAliasLimit`, even once deleted. */
  chosen: boolean;
  lastMessageAt: string | null;
  class: string;
  /** Messages accepted for it. */
  messageCount: number;
  /** Of those, the ones the drain hasn't acked yet, counted since `pendingSince`. */
  pendingCount: number;
  /** When the relay started counting `pendingCount`: it counts in memory, from its start. */
  pendingSince: string;
  expiresAt: string | null;
  maxMessages: number | null;
  rate: string | null;
}

export type AliasState = "pending" | "enabled" | "disabled" | "deleted" | "paused";

const USING = ["urn:ietf:params:jmap:core", "https://www.fastmail.com/dev/maskedemail"];

/** One JMAP method call; throws on a method-level error. */
export async function jmap<T>(method: string, args: Record<string, unknown>): Promise<T> {
  const res = await call(
    api.POST("/jmap/api/", { body: { using: USING, methodCalls: [[method, args, "0"]] } }),
  );
  const [name, result] = res.methodResponses[0] ?? [];
  if (name === "error") {
    const e = result as { type: string; description?: string };
    throw new Error(e.description ?? e.type);
  }
  return result as T;
}

interface SetResult {
  created?: Record<string, MaskedEmail> | null;
  notCreated?: Record<string, { description?: string; type: string }> | null;
  notUpdated?: Record<string, { description?: string; type: string }> | null;
}

export async function listAliases(accountId: string): Promise<MaskedEmail[]> {
  const r = await jmap<{ list: MaskedEmail[] }>("MaskedEmail/get", { accountId, ids: null });
  return r.list.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

export async function createAlias(
  accountId: string,
  fields: Record<string, unknown>,
): Promise<MaskedEmail> {
  const r = await jmap<SetResult>("MaskedEmail/set", { accountId, create: { new: fields } });
  const made = r.created?.new;
  if (!made) throw new Error(r.notCreated?.new?.description ?? "not created");
  return made;
}

/**
 * Keeps the address of an alias made before the account key, by typing it back: the relay checks
 * it's this alias's and seals it to the account key.
 */
export async function keepAddress(id: string, address: string): Promise<void> {
  await call(
    api.PUT("/api/ui/aliases/{id}/address", { params: { path: { id } }, body: { address } }),
  );
}

export async function updateAlias(
  accountId: string,
  id: string,
  patch: Record<string, unknown>,
): Promise<void> {
  const r = await jmap<SetResult>("MaskedEmail/set", { accountId, update: { [id]: patch } });
  const failed = r.notUpdated?.[id];
  if (failed) throw new Error(failed.description ?? failed.type);
}
