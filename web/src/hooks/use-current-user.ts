"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";

const FALLBACK: CurrentUser = { id: "1", name: "ARTEX", username: "ARTEX", email: "", avatar: "", role: "operator" };

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(() => auth.getCachedUser() ?? FALLBACK);

  useEffect(() => {
    let active = true;
    void auth.fetchCurrentUser().then((u) => {
      if (active && u) setUser(u);
    });
    return () => {
      active = false;
    };
  }, []);

  return user;
}
