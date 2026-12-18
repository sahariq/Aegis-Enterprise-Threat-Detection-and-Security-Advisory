import { lazy } from "react";
import { Navigate, Outlet, Route, Routes } from "react-router-dom";
import { ChatProvider } from "./context/ChatContext";
import { IDSStreamProvider } from "./context/IDSStreamContext";
import { LiveDetectionProvider } from "./context/LiveDetectionContext";
import LoginPage from "./features/account/LoginPage";
import NotFoundPage from "./features/account/NotFoundPage";
import SignUpPage from "./features/account/SignUpPage";
import RequireAuth from "./routes/RequireAuth";
import { Shell } from "./ui/Shell";

const OverviewPage = lazy(() => import("./features/traffic/OverviewPage"));
const AlertsPage = lazy(() => import("./features/traffic/AlertsPage"));
const DetectionsPage = lazy(() => import("./features/traffic/DetectionsPage"));
const ScansPage = lazy(() => import("./features/scans/ScansPage"));
const AssistantPage = lazy(() => import("./features/assistant/AssistantPage"));
const SettingsPage = lazy(() => import("./features/account/SettingsPage"));

/** Mounted after login because the API rejects anonymous requests. */
function LiveData() {
  return (
    <LiveDetectionProvider>
      <IDSStreamProvider>
        <ChatProvider>
          <Outlet />
        </ChatProvider>
      </IDSStreamProvider>
    </LiveDetectionProvider>
  );
}

export default function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route path="/signup" element={<SignUpPage />} />
      <Route element={<RequireAuth />}>
        <Route element={<LiveData />}>
          <Route element={<Shell />}>
            <Route path="/" element={<Navigate to="/dashboard" replace />} />
            <Route path="/dashboard" element={<OverviewPage />} />
            <Route path="/ids" element={<AlertsPage />} />
            <Route path="/monitor" element={<Navigate to="/ids" replace />} />
            <Route path="/ml-detection" element={<DetectionsPage />} />
            <Route path="/pentest" element={<ScansPage />} />
            <Route path="/chatbot" element={<AssistantPage />} />
            <Route path="/settings" element={<SettingsPage />} />
          </Route>
        </Route>
      </Route>
      <Route path="*" element={<NotFoundPage />} />
    </Routes>
  );
}
