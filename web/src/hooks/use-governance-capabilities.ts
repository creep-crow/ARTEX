"use client";

import { useMemo } from "react";

import { useCurrentUser } from "@/hooks/use-current-user";
import { type GovernanceCapabilities, getGovernanceCapabilities } from "@/lib/governance-capabilities";

export function useGovernanceCapabilities(): GovernanceCapabilities {
  const { id, role, capabilities, loading } = useCurrentUser();

  return useMemo(
    () => getGovernanceCapabilities({ id, role, capabilities, loading }),
    [id, role, capabilities, loading],
  );
}
