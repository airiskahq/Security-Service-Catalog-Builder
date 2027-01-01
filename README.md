# Security Service Catalog Builder

A catalog of the security services an organization delivers. Enter each service once, start from a template, map coverage to NIST CSF 2.0, keep the documents those services depend on, and export the audience you choose.

Live site: [https://security-service-catalog-builder.vercel.app](https://security-service-catalog-builder.vercel.app)

![Catalog list in the demo, showing the Acme Corp sample services](docs/images/catalog.png)

## Features

- Sign in with email and password, or a one-time sign-in link. The first account on a new project becomes Admin of one workspace and can invite other people.
- Open **Try the demo** at `/demo` with no account. The sample catalog is fictional, and edits last only until the tab is refreshed or closed.
- Record a service at Core, Operations, and Governance depth. Search, filter, archive, and review change history.
- Shop templates and starter packs, review them in a cart, and add them to the catalog.
- Edit dropdown lists, field visibility, and the service-owner directory.
- Map active services to NIST CSF 2.0 outcomes and read the coverage counts.
- Keep a registry of policies, standards, procedures, and tools. The catalog stores a link. It does not host the file.
- Export the current rows as CSV, Excel, Word, PDF, or JSON for a public or full audience.

## Quick start

Node.js 20.9 or newer.

```bash
npm install
cp .env.example .env.local
npm run dev
```

Open `http://localhost:3000`. Database setup, Auth redirects, and deployment are in [INSTALL.md](INSTALL.md).

## Usage

Open the catalog, add or edit a service, then export it or map it to NIST CSF 2.0. Templates can fill an empty catalog. Day-to-day steps are in the [user guide](<docs/Security Service Catalog Builder - User Guide.pdf>).

## Configuration

Copy `.env.example` to `.env.local` and set both names before `npm run dev` or a production build. Do not commit the values.

| Name | Purpose |
| --- | --- |
| `NEXT_PUBLIC_SUPABASE_URL` | The Supabase project URL for this deployment. |
| `NEXT_PUBLIC_SUPABASE_ANON_KEY` | The public API key for that project. |
| `NEXT_PUBLIC_SITE_URL` | The public origin used for auth email and callback redirects. |
| `SUPABASE_SERVICE_ROLE_KEY` | Server-only key for Auth rate limits and session revocation. Never expose it to the browser. |

## Deploy

Self-hosting and production setup are in [INSTALL.md](INSTALL.md).

## Tech stack

Next.js, React, and Supabase (Postgres and Auth).

## License

Source available under [PolyForm Noncommercial 1.0.0](LICENSE). Personal, educational, research, and nonprofit use is free. Commercial use needs a separate license. For commercial licensing, contact mikeminwell2002@protonmail.com.
