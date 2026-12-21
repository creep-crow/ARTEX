"use client";

import { useEffect, useState } from "react";

import { api } from "@/lib/api";
import { isApiError } from "@/lib/api-error";
import { auth, type CurrentUser, toCurrentUser } from "@/lib/auth";

const EMPTY_USER: CurrentUser = {
  id: "",
  name: "",
  username: "",
  email: "",
  avatar: "",
  role: "reviewer",
};

export function useCurrentUser(): CurrentUser {
  const [user, setUser] = useState<CurrentUser>(() => auth.getCurrentUser() ?? EMPTY_USER);

  useEffect(() => {
    const cached = auth.getCurrentUser();
    if (cached) setUser(cached);
    if (!auth.getToken()) return;

    let active = true;
    api
      .authMe()
      .then(({ user: serverUser }) => {
        if (!active || !serverUser) return;
        auth.setCachedUser(serverUser);
        setUser(toCurrentUser(serverUser));
      })
      .catch((err) => {
        if (!active) return;
        if (isApiError(err) && err.status === 401) {
          auth.clearToken();
          window.location.replace("/login");
        }
      });

    return () => {
      active = false;
    };
  }, []);

  return user;
}
