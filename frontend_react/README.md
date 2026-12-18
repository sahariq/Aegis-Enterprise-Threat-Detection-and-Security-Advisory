# Aegis Dashboard

A modern, responsive security dashboard for the Aegis Intrusion Detection System (IDS). Built with React, Vite, and Recharts, featuring a dark SaaS aesthetic optimized for real-time threat monitoring.

## Features

### 🔐 Authentication
- **Accounts**: Sign-up and login handled by the Aegis backend
- **Sessions**: 7-day HttpOnly cookie, never readable by page scripts
- **Protected Routes**: Dashboard access requires valid authentication
- **User Management**: Logout functionality and session handling

### 🎯 Core Functionality
- **Real-time Threat Detection**: Live monitoring of 5 SME-critical cyberattacks
  - SYN Flood
  - ARP-based MITM
  - Brute-force login attempts
  - DNS exfiltration
  - Application-layer (L7) anomalies
- **Live Alerts Feed**: Auto-refreshing alert stream with filtering and search
- **IDS Analytics**: Multi-tab interface with Overview, Live Alerts, Explainability, Analytics, and Threat Intel
- **Interactive Dashboards**: KPI cards, threat charts, and distribution visualizations
- **Settings Management**: Comprehensive configuration for alerts, notifications, and integrations

### 📱 Responsive Design
- **Desktop (≥1440px)**: Full-featured table views with detailed columns
- **Tablet (1024px)**: Optimized 2-column layouts with wrapped controls
- **Mobile (≤768px)**: Touch-friendly card views replacing tables
- **Small Mobile (≤480px)**: Compact layouts with optimized spacing
- **Mobile Menu**: Slide-out sidebar with backdrop overlay and escape key support

### 🎨 UI/UX Highlights
- Dark SaaS aesthetic with neon accents (purple, cyan, emerald)
- Smooth animations and transitions
- Responsive severity badges with color coding
- Interactive charts with hover states
- Mobile-optimized card views for alerts
- No horizontal scroll at any breakpoint

## Tech Stack

- **React 18** - UI framework
- **Vite** - Build tool with HMR
- **Recharts** - Data visualization
- **Lucide React** - Icon library
- **React Router** - Client-side routing
- **TypeScript** - Type safety (partial)
- **CSS3** - Custom styling with media queries

## Getting Started

### Prerequisites
- Node.js 20+ and npm
- The Aegis backend running on port 8000 (see the [main README](../README.md))

### Installation

1. **Install dependencies**
   ```bash
   npm install
   ```

2. **Start the backend** on port 8000. The dev server forwards `/api` and `/ws` to it; set `VITE_PROXY_TARGET` to use another address.

3. **Start development server**
   ```bash
   npm run dev
   ```
   
   The application will be available at `http://localhost:5173`

4. **Create an account**
   - Navigate to http://localhost:5173
   - Click "Create one" to register
   - Login with your credentials

5. **Build for production**
   ```bash
   npm run build
   ```

## Project Structure

```
aegis-dashboard/
├── src/
│   ├── api/              # API clients
│   ├── assets/           # Images
│   ├── context/          # Shared state (login, chat, IDS stream, live detections)
│   ├── features/         # One folder per module, each with its own CSS
│   │   ├── traffic/      # Overview, alerts and detections
│   │   ├── scans/        # Network scans and firewall rules
│   │   ├── assistant/    # Security assistant page and the Ask panel
│   │   └── account/      # Login, sign-up, settings and not found
│   ├── hooks/            # Live stream hook
│   ├── lib/              # Formatting, attack names and display preferences
│   ├── styles/           # Design tokens, base and shell styles
│   ├── ui/               # Shell and shared pieces
│   ├── App.tsx           # Routes
│   └── main.tsx          # App entry point
├── DESIGN.md             # Design rules
├── public/               # Static assets
└── package.json          # Dependencies and scripts
```

## Key Pages

- **Overview:** what is attacking now, traffic lanes by attack type, model results, latest scans
- **Alerts:** live attacks, details, blocking, false positives and the action history
- **Detections:** every judged flow, confidence chart, model results, filters and export
- **Scans:** start scans, read reports by port, explain CVEs, manage firewall rules
- **Assistant:** saved chats; the Ask panel opens the same chat on any page
- **Settings:** colours, clock, time zone, account and server status

## Responsive Breakpoints

| Breakpoint | Width | Layout Changes |
|------------|-------|----------------|
| Desktop XL | ≥1440px | Full multi-column layouts, wide tables |
| Desktop | 1200-1439px | Slightly condensed layouts |
| Tablet | 992-1199px | 2-column grids, wrapped controls |
| Tablet SM | 768-991px | Single column, stacked elements |
| Mobile | 481-768px | Card views, full-width buttons, mobile menu |
| Mobile SM | ≤480px | Compact spacing, smaller fonts |

## Development

### Available Scripts

- `npm run dev` - Start development server with HMR
- `npm run build` - Build for production
- `npm run preview` - Preview production build locally
- `npm run lint` - Run ESLint

### Mock Data

When the backend API is unavailable, the dashboard uses mock data generators located in `src/utils/mockDataGenerator.ts`. This includes:
- Recent alerts with realistic timestamps
- Metrics overview with severity counts
- Monthly threat trends
- Attack type distributions

### Styling

The project uses vanilla CSS with a custom design system:
- **Colors**: Dark backgrounds (#020617, #0f172a) with neon accents
- **Typography**: System fonts with careful hierarchy
- **Spacing**: Consistent 4px/8px grid
- **Animations**: Smooth transitions (0.2s ease)
- **Responsive**: Mobile-first approach with min-width media queries

## Browser Support

- Chrome/Edge 90+
- Firefox 88+
- Safari 14+
- Mobile browsers (iOS Safari, Chrome Mobile)

## Contributing

When adding new features:
1. Follow the existing component structure
2. Maintain responsive design at all breakpoints
3. Use the established color palette and spacing
4. Test with both API and mock data
5. Ensure no horizontal scroll on mobile

## License

[Your License Here]
