import { auth, signIn } from "@/auth";
import InvitationAcceptance from "@/components/invitation-acceptance";

export default async function AcceptInvitationPage({ searchParams }: { searchParams: Promise<{ token?: string }> }) {
  const { token } = await searchParams;
  if (!token || !/^[A-Za-z0-9_-]{32,256}$/.test(token)) {
    return <main className="invite-page"><section className="invite-card"><h1>Invalid invitation link</h1><p>The invitation token is missing or malformed. Ask the organization administrator to issue a new invitation.</p><a href="/login">Sign in</a></section></main>;
  }
  const session = await auth();
  if (!session?.user?.id) {
    return <main className="invite-page"><section className="invite-card"><span className="org-eyebrow">INFILINK ORGANIZATIONS</span><h1>Accept your invitation</h1><p>Sign in with the Keycloak account whose email address received this invitation. We will verify the email before adding you to the organization.</p><form action={async () => { "use server"; await signIn("keycloak", { redirectTo: `/invite/accept?token=${encodeURIComponent(token)}` }); }}><button className="org-submit" type="submit">Continue with Keycloak</button></form></section></main>;
  }
  return <main className="invite-page"><section className="invite-card"><span className="org-eyebrow">INFILINK ORGANIZATIONS</span><h1>Accept your invitation</h1><p>Signed in as <strong>{session.user.email ?? session.user.name ?? "Keycloak user"}</strong>. Continue to verify this invitation and join the organization.</p><InvitationAcceptance token={token} /></section></main>;
}
