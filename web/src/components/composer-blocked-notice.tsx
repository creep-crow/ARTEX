"use client";

import { InfoIcon, Loader2Icon, MessageCircleQuestionIcon, PauseIcon } from "lucide-react";

import { Button } from "@/components/ui/button";
import { cn } from "@/lib/utils";

export interface ComposerBlockedNoticeProps {
  message: string;
  onAskBtw: () => void;
  askBtwDisabled?: boolean;
  askBtwTitle?: string;
  onPauseAndSend?: () => void;
  pauseAndSendDisabled?: boolean;
  pauseAndSendPending?: boolean;
  className?: string;
}

export function ComposerBlockedNotice({
  message,
  onAskBtw,
  askBtwDisabled = false,
  askBtwTitle,
  onPauseAndSend,
  pauseAndSendDisabled = false,
  pauseAndSendPending = false,
  className,
}: ComposerBlockedNoticeProps) {
  return (
    <div
      role="status"
      aria-live="polite"
      data-slot="composer-blocked-notice"
      className={cn(
        "mb-2 flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/35 bg-amber-500/10 px-3 py-2 text-xs",
        className,
      )}
    >
      <span className="flex min-w-0 flex-1 items-center gap-1.5 text-amber-800 dark:text-amber-300">
        <InfoIcon className="size-3.5 shrink-0" />
        <span className="min-w-0 break-words">{message}</span>
      </span>
      <div className="flex shrink-0 flex-wrap items-center gap-1.5">
        {onPauseAndSend && (
          <Button
            type="button"
            size="xs"
            variant="default"
            onClick={onPauseAndSend}
            disabled={pauseAndSendPending ? true : pauseAndSendDisabled}
          >
            {pauseAndSendPending ? (
              <Loader2Icon className="animate-spin" data-icon="inline-start" />
            ) : (
              <PauseIcon data-icon="inline-start" />
            )}
            {pauseAndSendPending ? "暂停中…" : "暂停并发送"}
          </Button>
        )}
        <Button
          type="button"
          size="xs"
          variant="outline"
          onClick={onAskBtw}
          disabled={askBtwDisabled}
          title={askBtwTitle}
        >
          <MessageCircleQuestionIcon data-icon="inline-start" />
          作为 /btw 提问
        </Button>
      </div>
    </div>
  );
}
