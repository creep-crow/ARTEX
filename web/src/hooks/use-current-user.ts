"use client";

import { useCallback, useEffect, useState } from "react";

import { auth, type Capability, type CurrentUser, hasCapability } from "@/lib/auth";

const EMPTY_USER: CurrentUser = {
  id: "",
  name: "",
  username: "",
  email: "",
  avatar: "",
  role: "reviewer",
};

export interface CurrentUserState extends CurrentUser {
  loading: boolean;
  can: (capability: Capability | string) => boolean;
}

export function useCurrentUser(): CurrentUserState {
  const [user, setUser] = useState<CurrentUser>(() => auth.getCachedUser() ?? EMPTY_USER);
  const [loading, setLoading] = useState<boolean>(() => {
    const cached = auth.getCachedUser();
    return !cached || cached.capabilities === undefined;
  });

  useEffect(() => {
    let active = true;
    void auth
      .fetchCurrentUser()
      .then((serverUser) => {
        if (!active) return;
        if (serverUser) {
          setUser(serverUser);
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, []);

  const can = useCallback(
    (capability: Capability | string): boolean => {
      if (loading) return false;
      return hasCapability(user, capability);
    },
    [loading, user],
  );

  return {
    ...user,
    loading,
    can,
  };
}
