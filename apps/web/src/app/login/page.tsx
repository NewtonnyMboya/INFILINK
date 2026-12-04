import { auth, signIn } from "@/auth";
import { redirect } from "next/navigation";

const authConfigured = Boolean(
  process.env.AUTH_SECRET &&
  process.env.AUTH_KEYCLOAK_ID &&
  process.env.AUTH_KEYCLOAK_ISSUER
);

export default async function LoginPage() {
  const session = await auth();
  if (session) redirect("/");
  return (
    <main style={{ minHeight: "100vh", display: "grid", placeItems: "center", padding: 24, background: "#f7f9fc", fontFamily: "system-ui, sans-serif" }}>
      <section style={{ width: "100%", maxWidth: 420, padding: 32, border: "1px solid #e7edf4", borderRadius: 14, background: "#fff" }}>
        <p style={{ color: "#2864dc", fontSize: 12, fontWeight: 800, letterSpacing: ".12em" }}>INFILINK</p>
        <h1 style={{ color: "#15243b", fontSize: 26, marginBottom: 8 }}>Sign in to your workspace</h1>
        <p style={{ color: "#718096", fontSize: 14, lineHeight: 1.6 }}>Authentication is provided by the existing INFILINK Keycloak realm.</p>
        {authConfigured ? (
          <form action={async () => {
            "use server";
            await signIn("keycloak", { redirectTo: "/" });
          }}>
            <button type="submit" style={{ width: "100%", marginTop: 18, padding: 13, border: 0, borderRadius: 8, background: "#2864dc", color: "#fff", fontWeight: 700, cursor: "pointer" }}>
              Continue with Keycloak
            </button>
          </form>
        ) : (
          <p role="status" style={{ marginTop: 18, padding: 12, borderRadius: 8, background: "#fff7e8", color: "#805b1b", fontSize: 13, lineHeight: 1.6 }}>
            Sign-in is not enabled yet. Configure AUTH_SECRET and the AUTH_KEYCLOAK_* values in the runtime environment, then register the callback URI in Keycloak.
          </p>
        )}
        <a href="/" style={{ display: "inline-block", marginTop: 22, color: "#2864dc", fontSize: 13 }}>Return to overview</a>
      </section>
    </main>
  );
}
