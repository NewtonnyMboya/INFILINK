import NextAuth from "next-auth";
import Keycloak from "next-auth/providers/keycloak";

/**
 * Keycloak OIDC configuration.
 * Client identity and issuer are read from AUTH_KEYCLOAK_* environment variables.
 * The existing infilink-web client is public and uses PKCE; no client secret is sent.
 */
export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [
    Keycloak({
      // infilink-web is a public OIDC client. Enforce PKCE and do not send a client secret.
      client: { token_endpoint_auth_method: "none" },
      checks: ["pkce", "state"]
    })
  ],
  trustHost: process.env.AUTH_TRUST_HOST === "true",
  session: {
    strategy: "jwt"
  },
  callbacks: {
    async jwt({ token, profile }) {
      // Keycloak must expose realm_access.roles in the OIDC UserInfo profile.
      const claims = profile as { realm_access?: { roles?: unknown } } | undefined;
      const roles = claims?.realm_access?.roles;
      if (Array.isArray(roles)) {
        token.realmRoles = roles.filter((role): role is string => typeof role === "string");
      }
      return token;
    },
    async session({ session, token }) {
      if (session.user) {
        session.user.id = token.sub ?? "";
        (session.user as typeof session.user & { roles?: string[] }).roles =
          Array.isArray(token.realmRoles) ? token.realmRoles.filter((role): role is string => typeof role === "string") : [];
      }
      return session;
    }
  }
});
