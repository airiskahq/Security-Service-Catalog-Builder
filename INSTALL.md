# Install

Self-hosting steps for the Security Service Catalog Builder. Source available under [PolyForm Noncommercial 1.0.0](LICENSE). Personal, educational, research, and nonprofit use is free. Commercial use needs a separate license. For commercial licensing, contact mikeminwell2002@protonmail.com.

These steps change a database or a host only when you apply them there.

## What you need

- Node.js 20.9 or newer
- npm
- A Supabase project you control
- Optional: the [Supabase CLI](https://supabase.com/docs/guides/cli) and Docker, for a database that runs on this machine

The browser uses the public API key. Production also needs the server-only `SUPABASE_SERVICE_ROLE_KEY` for Auth rate limits and session revocation. Do not commit that key, and never put it in a `NEXT_PUBLIC_` variable.

## 1. Get the code

```bash
git clone https://github.com/airiskahq/Security-Service-Catalog-Builder.git
cd Security-Service-Catalog-Builder
npm install
cp .env.example .env.local
```

## 2. Create the Supabase project

In the Supabase dashboard, create a project and wait until the database is ready. From **Project Settings → API**, copy the project URL and the anon public key. If the dashboard shows a publishable key in that place, use that. Leave the service-role key in the dashboard.

## 3. Run the migrations

Apply every file in `supabase/migrations` in filename order. The set in this repository runs from `0001_v1_catalog_core.sql` through `0023_wave3_auth_security_hardening.sql`. None of them drop tables or columns that already hold data.

In **SQL Editor → New query**, paste and run each file in that order.

With the CLI, from this directory:

```bash
supabase link
supabase db push
```

`supabase link` asks which project to use. Point it at the project you intend to use.

Skip `supabase/seed.sql`. It inserts fictional workspaces that have no members. **Load sample catalog** on an empty workspace is the supported sample.

## 4. Configure Auth

**Authentication → Providers → Email**

- Leave Email enabled.
- Set the minimum password length to 8, matching the app.
- Turn **Confirm email** on before anyone else uses the project. Invites are accepted only from the invite link, and only after the mailbox is confirmed.
- Keep Supabase Auth rate limits enabled. The app also limits sign-in, magic-link, sign-up, password-reset, and callback attempts on its own routes. A caller who uses the public anon key against Auth directly skips the app limiter and is bound only by the project Auth limits.

**Authentication → URL Configuration**

- Site URL: the origin people will use, such as `http://localhost:3000` or `https://<your-production-origin>`.
- Redirect URLs, one per origin, all ending in `/auth/callback`:
  - `http://localhost:3000/auth/callback`
  - `http://127.0.0.1:3000/auth/callback`
  - `https://<your-production-origin>/auth/callback`

Signup confirmation, the one-time sign-in link, and password reset all return to `/auth/callback`. Add a redirect before the first real email, or Supabase will refuse it.

**Authentication → Emails → SMTP**

The built-in mailer is meant for trials. For a real workspace, add your SMTP host, port, username, and password in the dashboard, and set the sender name and address. The default templates work with this app's callback.

## 5. Configure the app

Put the project URL and the public API key in `.env.local`:

```
NEXT_PUBLIC_SUPABASE_URL=<your-supabase-url>
NEXT_PUBLIC_SUPABASE_ANON_KEY=<your-anon-key>
SUPABASE_SERVICE_ROLE_KEY=<your-service-role-key>
```

Keep the service-role key on the server only. Then:

```bash
npm run dev
```

Open `http://localhost:3000`. Choose **Create account**. The form asks for a first name, last name, email, and password. The first account on an empty project becomes Admin of one workspace, named from the first name. Rename it later in **Workspace settings**.

With email confirmation on, use the link in the message. Invite the next person from Workspace settings. They join only after they open the invite link.

## 6. Deploy

On Vercel, import this Git repository. Before the first deploy, set the same two variables for the environments you use:

```
NEXT_PUBLIC_SUPABASE_URL=<your-supabase-url>
NEXT_PUBLIC_SUPABASE_ANON_KEY=<your-anon-key>
NEXT_PUBLIC_SITE_URL=https://<your-production-origin>
SUPABASE_SERVICE_ROLE_KEY=<your-service-role-key>
```

Framework preset: Next.js. Build command: `npm run build`. Install command: `npm ci` or `npm install`.

Next.js reads `NEXT_PUBLIC_*` at build time, so change the variables and redeploy. A build without them shows **This deployment is not configured**. **Try the demo** at `/demo` still opens.

Add that site's origin to the Supabase redirect URLs, ending in `/auth/callback`, before sending a confirmation or reset email.

## Updating

Pull the latest code, run `npm install`, and apply any new files in `supabase/migrations` that are not on the database yet. Keep filename order. Then restart `npm run dev`, or redeploy.
