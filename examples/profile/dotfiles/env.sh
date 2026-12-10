# Source this from your shell rc file (bash, zsh or any POSIX shell), e.g.:
#   [ -f "${XDG_CONFIG_HOME:-$HOME/.config}/agentfiles/env.sh" ] && . "${XDG_CONFIG_HOME:-$HOME/.config}/agentfiles/env.sh"

# OpenCode reads skills only through ~/.config/opencode/skills (-> ~/.agents/skills), so
# Claude-only skills in ~/.claude/skills are not loaded twice.
export OPENCODE_DISABLE_CLAUDE_CODE_SKILLS=1
