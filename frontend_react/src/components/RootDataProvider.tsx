/**
 * Root Data Provider
 * Initializes and manages global data polling
 * Wraps entire app to ensure data flows to all routes
 */

import React, { useEffect } from 'react';
import { useLocation } from 'react-router-dom';
import { getIDSDataService } from '../services/idsDataService';

interface RootDataProviderProps {
  children: React.ReactNode;
  pollingInterval?: number;
}

export const RootDataProvider: React.FC<RootDataProviderProps> = ({
  children,
  pollingInterval = 3000,
}) => {
  const location = useLocation();
  const disablePolling =
    location.pathname.startsWith('/ids') || location.pathname.startsWith('/monitor');

  useEffect(() => {
    const dataService = getIDSDataService({
      pollingInterval,
      enableAutoPolling: false,
    });

    if (disablePolling) {
      if (dataService.isActive()) {
        dataService.stopPolling();
      }

      return () => {
        dataService.stopPolling();
      };
    }

    if (!dataService.isActive()) {
      dataService.startPolling();
    }

    return () => {
      dataService.stopPolling();
    };
  }, [disablePolling, pollingInterval]);

  return <>{children}</>;
};
