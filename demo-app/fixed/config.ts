// Fixed demo config: read server-only credentials from environment variables.
// Do NOT expose secret keys via NEXT_PUBLIC_ prefixes.

export function getServerConfig() {
  return {
    awsAccessKeyId: process.env.AWS_ACCESS_KEY_ID ?? "",
    awsSecretAccessKey: process.env.AWS_SECRET_ACCESS_KEY ?? "",
    githubToken: process.env.GITHUB_TOKEN ?? "",
    stripeSecretKey: process.env.STRIPE_SECRET_KEY ?? "",
  };
}
