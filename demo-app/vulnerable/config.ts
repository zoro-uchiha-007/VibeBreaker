// Deliberately vulnerable demo config — ALL SECRETS ARE FAKE PLACEHOLDERS.
// None of these values work against any real service.

// Fake AWS example access key (standard documentation placeholder format)
export const awsAccessKeyId = "AKIA9Z4K7M2P8Q5R3T6V";
export const awsSecretAccessKey = "wJalrXUtnFEMI/K7MDENG/bPxRfiCY9EXAMPLEKEY";

// Fake GitHub personal access token shape (synthetic random-looking fixture, NOT a real token)
export const githubToken = "ghp_VibeBreakDemo9k2M7pQ4xR8tW3zN6bC5vL1aF";

// Secret-named environment variable wrongly exposed to frontend bundle
export const stripeClientRef = process.env.NEXT_PUBLIC_STRIPE_SECRET_KEY;
