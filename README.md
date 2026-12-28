# SentinelIQ Security Dashboard

SentinelIQ is a responsive security operations dashboard for reviewing vulnerability feeds and public-style security logs. It provides a unified interface for severity analysis, remediation guidance, environment switching, and alert management.

## Screenshots

Run the application locally to view the dashboard. It includes a desktop security operations layout and responsive mobile navigation.

## Features

- Live CISA Known Exploited Vulnerabilities (KEV) data through a local Vite proxy
- Bundled fallback data for offline or restricted environments
- Five isolated environments:
  - CISA vulnerabilities
  - Public application and infrastructure logs
  - AWS CloudTrail
  - Azure Security
  - Kubernetes Audit
- Severity filtering and searchable findings
- Alert detail drawer with remediation recommendations
- Pagination and CSV export
- Endpoint, threat intelligence, rules, agents, and configuration management views
- Responsive navigation and environment switching

## Technology

- React 19
- Vite 8
- Lucide React icons
- Native CSS
- Oxlint

## Getting Started

### Requirements

- Node.js 20 or newer
- npm 10 or newer

### Installation

```bash
git clone https://github.com/vishalshukla10/sentineliq-security-dashboard.git
cd sentineliq-security-dashboard
npm install
```

### Development

```bash
npm run dev
```

Open `http://localhost:5173`.

### Production Build

```bash
npm run build
npm run preview
```

The production build is generated in `dist/`.

### Lint

```bash
npm run lint
```

## Public Feed and Sample Data

The CISA environment first requests the public KEV catalog through `/api/cisa`. Vite proxies this request to CISA so browser CORS restrictions do not prevent loading the data.

If the live feed is unavailable, the application loads [public CISA/CVE sample data](/public/sample-vulnerabilities.json).

Additional environment samples are stored in `public/`:

- `sample-public-logs.json`
- `sample-cloudtrail.json`
- `sample-azure-security.json`
- `sample-kubernetes-audit.json`

These files are demonstration datasets and do not represent a connection to a production security system.

## Custom JSON Endpoints

Use **Connect endpoint** to load JSON findings from a custom API.

Supported top-level shapes include:

```json
[]
```

```json
{
  "logs": []
}
```

```json
{
  "events": []
}
```

```json
{
  "alerts": []
}
```

For CISA-shaped data, use:

```json
{
  "vulnerabilities": []
}
```

Each record is analyzed locally. CISA records use `cveID`, `vendorProject`, `product`, `vulnerabilityName`, `dateAdded`, and `requiredAction`. Generic logs are classified from keywords in their JSON content.

Custom endpoints must allow CORS when called directly from the browser.

## Project Structure

```text
public/             Public sample datasets and static assets
src/App.jsx         Dashboard views and application behavior
src/App.css         Dashboard styling
src/index.css       Global base styles
src/main.jsx        React entry point
vite.config.js      Vite server and CISA proxy configuration
```

## Available Commands

| Command | Purpose |
| --- | --- |
| `npm run dev` | Start the Vite development server |
| `npm run build` | Create the production build |
| `npm run preview` | Preview the production build |
| `npm run lint` | Run Oxlint |

## Deployment

The `dist/` directory can be deployed to a static hosting provider. Configure a reverse proxy or server-side rewrite for `/api/cisa` if live CISA data is required in production.

Example static hosts include GitHub Pages, Netlify, Vercel, and Cloudflare Pages.

## Security Notice

The management pages and remediation controls are interactive dashboard demonstrations. Data is stored in browser state and resets when the page is refreshed unless persisted by a future backend integration.

Do not enter secrets or production credentials into the demo interface.

## Contributing

1. Fork the repository.
2. Create a branch for the change.
3. Run `npm run lint` and `npm run build`.
4. Commit the changes with a clear message.
5. Open a pull request.

## License

No license has been declared for this repository. Copyright remains with the author unless an open-source license is added.
