"use client";

import { useEffect, useState } from "react";

import { auth, type CurrentUser } from "@/lib/auth";

const EMPTY_USER: CurrentUser = {
  id: "",
  name: "",
  username: "",
  email: "",
  avatar: "",
  role: "reviewer",
};

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(() => auth.getCachedUser() ?? EMPTY_USER);

  useEffect(() => {
    let active = true;
    void auth.fetchCurrentUser().then((serverUser) => {
      if (!active || !serverUser) return;
      setUser(serverUser);
    });
    return () => {
      active = false;
    };
  }, []);

  return user;
}
