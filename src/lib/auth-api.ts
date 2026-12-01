type ApiProblem = { detail?: string; message?: string }

function apiBase() {
  const api = import.meta.env.VITE_AUTH_API_URL?.replace(/\/$/, "")
  if (!api) throw new Error("Configure VITE_AUTH_API_URL para conectar ao serviço de autenticação.")
  return api
}

export async function postAuthJson<TResponse>(path: string, body: unknown): Promise<TResponse> {
  const base = apiBase()
  const csrfResponse = await fetch(`${base}/auth/csrf`, { credentials: "include" })
  if (!csrfResponse.ok) throw new Error("Não foi possível iniciar a solicitação segura.")
  const csrf = (await csrfResponse.json()) as { token: string }

  const response = await fetch(`${base}${path}`, {
    method: "POST",
    credentials: "include",
    headers: { "Content-Type": "application/json", "X-XSRF-TOKEN": csrf.token },
    body: JSON.stringify(body),
  })
  const data = (await response.json().catch(() => ({}))) as ApiProblem & Record<string, unknown>
  if (!response.ok) throw new Error(data.detail || data.message || "Não foi possível concluir a solicitação.")
  return data as TResponse
}
