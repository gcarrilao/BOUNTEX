-- Per-task chat-autonomy dial. "manual" (the default) means talking to a task's
-- main agent never resumes a paused/completed scan: the chat can still dispatch a
-- bounded one-off worker (add_intent) that returns a result, but the paused
-- planner and its paused intents are NOT renewed. "semi_automatic" keeps the
-- earlier behaviour where a chat turn revives the task into autonomous planning.
-- This gates only chat-driven revival; it does not change how a task runs
-- autonomously from launch, nor any explicit operator resume via task control.
ALTER TABLE tasks ADD COLUMN IF NOT EXISTS mode TEXT NOT NULL DEFAULT 'manual';
ALTER TABLE tasks DROP CONSTRAINT IF EXISTS tasks_mode_check;
ALTER TABLE tasks ADD CONSTRAINT tasks_mode_check CHECK (mode IN ('manual', 'semi_automatic'));
