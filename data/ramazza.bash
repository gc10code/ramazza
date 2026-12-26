# bash completion for ramazza
_ramazza() {
    local cur=$2 prev=$3
    case $prev in
    -r | --risk) COMPREPLY=($(compgen -W "safe caution all" -- "$cur")); return ;;
    -o | --script) compopt -o filenames; COMPREPLY=($(compgen -f -- "$cur")); return ;;
    -n | --top | -d | --depth | -m | --min | -O | --older | -t | --threads) return ;;
    esac
    if [[ $cur == -* ]]; then
        COMPREPLY=($(compgen -W "--top --depth --min --older --risk --script --commands --all-disks --threads --json --version --help" -- "$cur"))
    elif ((COMP_CWORD == 1)); then
        COMPREPLY=($(compgen -W "info scan big dupes junk clean gui" -- "$cur"))
    else
        local IFS=$'\n'
        compopt -o filenames
        COMPREPLY=($(compgen -d -- "$cur"))
    fi
}
complete -F _ramazza ramazza
