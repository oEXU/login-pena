import { useEffect, useState } from "react"
import PenaLogoImage from "@/assets/pena-logo.png"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { postAuthJson } from "@/lib/auth-api"

type SetupData = { qrCodeDataUrl: string; otpauthUri: string }

export function SetupPage() {
  const [inviteToken] = useState(() => {
    const token = window.location.hash.slice(1)
    if (token) window.history.replaceState(null, "", `${window.location.pathname}${window.location.search}`)
    return token
  })
  const [setup, setSetup] = useState<SetupData | null>(null)
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null)
  const [code, setCode] = useState("")
  const [message, setMessage] = useState("")
  const [busy, setBusy] = useState(false)

  useEffect(() => {
    if (!inviteToken) {
      setMessage("O convite está ausente ou expirou. Solicite um novo convite ao administrador.")
      return
    }
    postAuthJson<SetupData>("/2fa/setup", { inviteToken })
      .then(setSetup)
      .catch((error: unknown) => setMessage(error instanceof Error ? error.message : "Não foi possível iniciar a configuração."))
  }, [inviteToken])

  async function confirm(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setBusy(true)
    setMessage("")
    try {
      const response = await postAuthJson<{ recoveryCodes: string[] }>("/2fa/confirm", { inviteToken, code })
      setRecoveryCodes(response.recoveryCodes)
      setMessage("Autenticador confirmado. Guarde os códigos de recuperação em local seguro.")
    } catch (error) {
      setMessage(error instanceof Error ? error.message : "Código inválido ou convite expirado.")
    } finally {
      setBusy(false)
    }
  }

  return (
    <main className="relative flex min-h-screen items-center justify-center overflow-hidden p-5 sm:p-8">
      <div aria-hidden="true" className="pointer-events-none absolute inset-0">
        <div className="auth-glow auth-glow-wide" />
        <div className="auth-glow auth-glow-soft" />
      </div>
      <section className="relative z-10 w-full max-w-md space-y-5 rounded-xl border border-border bg-background/90 p-6 shadow-lg">
        <div className="flex items-center gap-2">
          <img src={PenaLogoImage} alt="" className="size-9 object-contain" />
          <span className="text-xl font-semibold tracking-tight">Pena <span className="text-red-500">Pay</span></span>
        </div>
        <div>
          <h1 className="text-2xl font-bold">Configure seu autenticador</h1>
          <p className="mt-1 text-sm text-muted-foreground">Escaneie o QR no Google Authenticator, Authy ou aplicativo compatível.</p>
        </div>
        {setup && !recoveryCodes && <>
          <img src={setup.qrCodeDataUrl} alt="QR code para configurar o autenticador" className="mx-auto size-64 rounded bg-white p-2" />
          <details className="text-sm">
            <summary className="cursor-pointer underline">Não consegue escanear?</summary>
            <code className="mt-2 block break-all rounded bg-muted p-3">{new URL(setup.otpauthUri).searchParams.get("secret")}</code>
          </details>
          <form className="space-y-3" onSubmit={confirm}>
            <label htmlFor="setup-code" className="text-sm text-muted-foreground">Digite o código de 6 dígitos mostrado pelo aplicativo</label>
            <Input id="setup-code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" maxLength={6} required value={code} onChange={(event) => setCode(event.target.value.replace(/\D/g, "").slice(0, 6))} />
            <Button className="w-full" disabled={busy}>{busy ? "Confirmando..." : "Ativar autenticador"}</Button>
          </form>
        </>}
        {recoveryCodes && <div className="rounded bg-muted p-4">
          <p className="mb-3 text-sm">Cada código funciona uma vez. Guarde-os agora; eles não serão exibidos novamente.</p>
          <ul className="grid grid-cols-2 gap-2 font-mono text-sm">{recoveryCodes.map((value) => <li key={value}>{value}</li>)}</ul>
          <a className="mt-5 block text-center text-sm underline" href="/">Ir para o login</a>
        </div>}
        {message && <p role="status" className="text-sm text-muted-foreground">{message}</p>}
        {!recoveryCodes && <a className="block text-center text-sm underline" href="/">Voltar ao login</a>}
      </section>
    </main>
  )
}
