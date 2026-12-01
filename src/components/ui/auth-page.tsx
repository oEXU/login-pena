import React from "react"
import { useEffect, useLayoutEffect, useState } from "react"
import {
  AtSignIcon,
  ChevronLeftIcon,
  MoonIcon,
  SunIcon,
} from "lucide-react"
import PenaLogoImage from "@/assets/pena-logo.png"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { postAuthJson } from "@/lib/auth-api"

export function AuthPage() {
  const [isDark, setIsDark] = useState(true)
  const [quoteIndex, setQuoteIndex] = useState(0)
  const [authMessage, setAuthMessage] = useState("")
  const [email, setEmail] = useState("")
  const [code, setCode] = useState("")
  const [challengeId, setChallengeId] = useState("")
  const [remainingSeconds, setRemainingSeconds] = useState(0)
  const [authStep, setAuthStep] = useState<"email" | "code">("email")
  const [loadingEmail, setLoadingEmail] = useState(false)

  async function handleEmailSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAuthMessage("")
    setLoadingEmail(true)
    try {
      const data = await postAuthJson<{ challengeId: string; message: string; expiresInSeconds: number }>("/auth/identify", { email })
      setChallengeId(data.challengeId)
      setRemainingSeconds(data.expiresInSeconds)
      setAuthStep("code")
      setAuthMessage(data.message)
    } catch (error) {
      setAuthMessage(error instanceof Error ? error.message : "Não foi possível enviar o código.")
    } finally {
      setLoadingEmail(false)
    }
  }

  async function handleCodeSubmit(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault()
    setAuthMessage("")
    setLoadingEmail(true)
    try {
      await postAuthJson("/auth/verify-2fa", { code, challengeId })
      setAuthMessage("Código confirmado. Login realizado.")
    } catch (error) {
      setAuthMessage(error instanceof Error ? error.message : "Não foi possível validar o código.")
    } finally {
      setLoadingEmail(false)
    }
  }

  const quotes = [
    { text: "O dinheiro nunca dorme.", author: "Gordon Gekko" },
    {
      text: "Nunca tente vencer pela força aquilo que pode ser vencido pelo engano.",
      author: "Maquiavel",
    },
    {
      text: "Não é preciso fazer coisas extraordinárias para obter resultados extraordinários.",
      author: "Warren Buffett",
    },
    {
      text: "O segredo dos negócios é saber algo que ninguém mais sabe.",
      author: "Aristóteles Onassis",
    },
    { text: "Faça dinheiro, não faça barulho.", author: "Provérbio popular" },
  ]

  useLayoutEffect(() => {
    document.documentElement.classList.toggle("dark", isDark)
  }, [isDark])

  useEffect(() => {
    const intervalId = window.setInterval(() => {
      setQuoteIndex((current) => (current + 1) % quotes.length)
    }, 2870)

    return () => window.clearInterval(intervalId)
  }, [quotes.length])

  useEffect(() => {
    if (authStep !== "code" || remainingSeconds <= 0) return
    const intervalId = window.setInterval(() => setRemainingSeconds((value) => Math.max(0, value - 1)), 1000)
    return () => window.clearInterval(intervalId)
  }, [authStep, remainingSeconds])

  return (
    <main className="relative min-h-screen lg:grid lg:grid-cols-2">
      <section className="bg-muted/60 relative hidden min-h-screen flex-col border-r border-border p-10 lg:flex">
        <div className="from-background absolute inset-0 z-10 bg-gradient-to-t to-transparent" />
        <div className="z-10 flex items-center gap-2">
          <PenaPayLogo />
        </div>
        <div className="z-10 mt-auto max-w-lg">
          <blockquote key={quoteIndex} className="quote-transition space-y-2">
            <p className="text-xl leading-relaxed" aria-live="polite">
              &ldquo;{quotes[quoteIndex].text}&rdquo;
            </p>
            <footer className="font-mono text-sm font-semibold">
              -{quotes[quoteIndex].author}
            </footer>
          </blockquote>
        </div>
        <div className="absolute inset-0 overflow-hidden">
          <FloatingPaths position={1} />
          <FloatingPaths position={-1} />
        </div>
      </section>

      <section className="relative flex min-h-screen flex-col justify-center overflow-hidden p-5 sm:p-8">
        <div aria-hidden="true" className="pointer-events-none absolute inset-0">
          <div className="auth-glow auth-glow-wide" />
          <div className="auth-glow auth-glow-soft" />
        </div>
        <Button
          variant="ghost"
          className="absolute left-5 top-5 z-20 sm:left-7 sm:top-7"
          asChild
        >
          <a href="/">
            <ChevronLeftIcon className="me-2 size-4" aria-hidden="true" />
            Início
          </a>
        </Button>

        <div className="relative z-10 mx-auto w-full max-w-sm space-y-5">
          <div className="flex items-center gap-2 lg:hidden">
            <PenaPayLogo />
          </div>
          <div className="flex flex-col space-y-1">
            <h1 className="font-heading text-2xl font-bold tracking-wide">
              Entre na sua conta.
            </h1>
            <p className="text-base text-muted-foreground">
              Acesse sua conta Pena Pay com seu aplicativo autenticador.
            </p>
          </div>

          <form className="space-y-2" onSubmit={authStep === "email" ? handleEmailSubmit : handleCodeSubmit}>
            <label htmlFor={authStep === "email" ? "email" : "code"} className="text-start text-xs text-muted-foreground">
              {authStep === "email" ? (
                <>Informe o e-mail associado à sua conta</>
              ) : (
                <>Informe o código do seu aplicativo autenticador para <strong>{email}</strong></>
              )}
            </label>
            {authStep === "email" ? <div className="relative h-max">
              <Input
                id="email"
                name="email"
                type="email"
                autoComplete="email"
                required
                placeholder="seu.email@exemplo.com.br"
                aria-label="Endereço de e-mail"
                className="peer ps-9"
                value={email}
                onChange={(event) => setEmail(event.target.value)}
              />
              <div className="pointer-events-none absolute inset-y-0 start-0 flex items-center justify-center ps-3 text-muted-foreground peer-disabled:opacity-50">
                <AtSignIcon className="size-4" aria-hidden="true" />
              </div>
            </div> : <Input id="code" name="code" inputMode="text" autoComplete="one-time-code" pattern="[A-Za-z0-9_-]{6,32}" maxLength={32} required placeholder="Código TOTP ou de recuperação" aria-label="Código do autenticador ou de recuperação" value={code} onChange={(event) => setCode(event.target.value.replace(/[^A-Za-z0-9_-]/g, "").slice(0, 32))} />}
            {authStep === "code" && <p className="text-xs text-muted-foreground" aria-live="polite">Desafio expira em {Math.floor(remainingSeconds / 60)}:{String(remainingSeconds % 60).padStart(2, "0")}</p>}
            <Button type="submit" className="w-full" disabled={loadingEmail}>
              <span>{loadingEmail ? "Aguarde..." : authStep === "email" ? "Continuar" : "Verificar código"}</span>
            </Button>
            {authStep === "code" && <button type="button" className="w-full text-sm underline" onClick={() => { setAuthStep("email"); setCode(""); setAuthMessage("") }}>Usar outro e-mail</button>}
            {authMessage && <p role="status" className="text-sm text-muted-foreground">{authMessage}</p>}
          </form>

          <p className="mt-8 text-sm leading-relaxed text-muted-foreground">
            Ao clicar em continuar, você concorda com nossos{" "}
            <a role="link" className="font-bold underline underline-offset-4 hover:text-primary">
              Termos de Serviço
            </a>{" "}
            and{" "}
            <a role="link" className="font-bold underline underline-offset-4 hover:text-primary">
              Política de Privacidade
            </a>
            .
          </p>
        </div>
      </section>
      <button
        type="button"
        onClick={() => setIsDark((dark) => !dark)}
        className="fixed bottom-5 right-5 z-30 inline-flex size-10 items-center justify-center rounded-full border border-border bg-background/90 text-foreground shadow-sm backdrop-blur transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring"
        aria-label={isDark ? "Ativar modo claro" : "Ativar modo escuro"}
        title={isDark ? "Modo claro" : "Modo escuro"}
      >
        {isDark ? <SunIcon className="size-4" aria-hidden="true" /> : <MoonIcon className="size-4" aria-hidden="true" />}
      </button>
    </main>
  )
}

function PenaPayLogo() {
  return (
    <div className="flex items-center gap-2">
      <img src={PenaLogoImage} alt="" className="size-9 shrink-0 object-contain" />
      <span className="text-xl font-semibold tracking-tight">
        Pena <span className="text-red-500">Pay</span>
      </span>
    </div>
  )
}

function FloatingPaths({ position }: { position: number }) {
  const paths = Array.from({ length: 36 }, (_, i) => ({
    id: i,
    d: `M-${380 - i * 5 * position} -${189 + i * 6}C-${
      380 - i * 5 * position
    } -${189 + i * 6} -${312 - i * 5 * position} ${216 - i * 6} ${
      152 - i * 5 * position
    } ${343 - i * 6}C${616 - i * 5 * position} ${470 - i * 6} ${
      684 - i * 5 * position
    } ${875 - i * 6} ${684 - i * 5 * position} ${875 - i * 6}`,
    width: 0.5 + i * 0.03,
  }))

  return (
    <div className="pointer-events-none absolute inset-0">
      <svg
        className="h-full w-full text-red-800 dark:text-red-700"
        viewBox="0 0 696 316"
        fill="none"
        aria-hidden="true"
      >
        <title>Linhas decorativas de fundo</title>
        <g className="floating-paths-motion">
          {paths.map((path) => (
            <path
              key={path.id}
              className="floating-path"
              d={path.d}
              stroke="currentColor"
              strokeWidth={path.width}
              strokeOpacity={0.1 + path.id * 0.02}
              style={{ "--path-index": path.id } as React.CSSProperties}
            />
          ))}
        </g>
      </svg>
    </div>
  )
}




