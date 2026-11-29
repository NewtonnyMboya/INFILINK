import NextAuth from "next-auth";
import Keycloak from "next-auth/providers/keycloak";

/**
 * Keycloak OIDC configuration.
 * Provider credentials are read from AUTH_KEYCLOAK_* environment variables.
 * Keep AUTH_SECRET and the client secret in the runtime secret manager.
 */
export const { handlers, auth, signIn, signOut } = NextAuth({
  providers: [Keycloak],
  trustHost: process.env.AUTH_TRUST_HOST === "true",
  session: {
    strategy: "jwt"
  },
  callbacks: {
    async session({ session, token }) {
      if (session.user && token.sub) {
        session.user.id = token.sub;
      }
      return session;
    }
  }
});
