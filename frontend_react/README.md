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
│   ├── components/       # Reusable React components, grouped by topic
│   ├── context/          # Shared state (login, chat, IDS stream, live detections)
│   ├── hooks/            # Custom React hooks
│   ├── pages/            # One component per route
│   │   ├── DashboardPage.jsx      # Main dashboard with KPIs
│   │   ├── IDSPage.tsx            # Live IDS alerts and explanations
│   │   ├── MLDetectionPage.jsx    # ML model detections
│   │   ├── PentestPage.jsx        # Network scans and firewall policies
│   │   ├── ChatbotPage.tsx        # Security advisor
│   │   ├── SettingsPage.tsx       # Settings
│   │   └── ...                    # Login, sign-up and not found
│   ├── theme/            # Design tokens
│   ├── utils/            # Utility functions
│   ├── App.jsx           # Routes
│   ├── index.css         # Global styles and responsive CSS
│   └── main.jsx          # App entry point
├── public/               # Static assets
└── package.json          # Dependencies and scripts
```

## Key Pages

### Dashboard
- 8 KPI cards (Active Alerts, Total Detections, Response Time, Detection Rate, Model Health, Agent Status, Top Attack Types, Risk Score)
- Threats Detected line chart
- Advisory Insights
- Pentesting Summary
- Recent Alerts

### IDS Page
- Live alert feed with a details panel
- XAI Inspector explaining why the model flagged an alert
- Block IP and false positive actions

### Settings (4 Tabs)
1. **General**: System preferences and display options
2. **Alerts & Detection**: Sensitivity slider, thresholds, auto-response
3. **Notifications**: Email, Slack, webhook configurations
4. **Integrations**: SIEM, ticketing, and external service connections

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
