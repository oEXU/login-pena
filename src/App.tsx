import { AuthPage } from "@/components/ui/auth-page"
import { SetupPage } from "@/components/ui/setup-page"

export default function App() {
  return window.location.pathname === "/setup" ? <SetupPage /> : <AuthPage />
}
