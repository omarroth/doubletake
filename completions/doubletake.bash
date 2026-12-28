# Bash completion for doubletake. Requires bash-completion.

_doubletake_complete_words()
{
    # These fixed word lists contain no spaces inside individual candidates.
    # shellcheck disable=SC2207
    COMPREPLY=( $(compgen -W "$1" -- "$cur") )
    return 0
}

_doubletake_complete_flags()
{
    local -a options=("$@")
    if [[ $cur == --* ]]; then
        options=("${options[@]/#-/--}")
    fi
    _doubletake_complete_words "${options[*]}"
}

_doubletake_complete_value()
{
    case $option in
        hwaccel) _doubletake_complete_words 'auto nvenc vaapi v4l2 openh264 none' ;;
        video-codec) _doubletake_complete_words 'auto h264 hevc' ;;
        fairplay-version) _doubletake_complete_words '0 2 3' ;;
        audio-source) _doubletake_complete_words 'output monitor' ;;
        cred-backend) _doubletake_complete_words 'file keyring' ;;
        resolution|s) _doubletake_complete_words 'max 1280x720 1920x1080 2560x1440 3840x2160' ;;
        creds|socket) _filedir ;;
        video-source) _doubletake_complete_words 'virtual'; _filedir ;;
        play-rate) _doubletake_complete_words '0.5 0.75 1 1.25 1.5 2' ;;
        target|port|companion-port|code|device-id|fps|bitrate|target-latency-ms|port-range|play-url|play-start|x11-window-id|x11-window-name) ;;
        pair|test|no-audio|no-video|debug|daemonize|no-cursor|version)
            if [[ $assigned != true ]]; then return 1; fi
            _doubletake_complete_words 'true false'
            ;;
        *) return 1 ;;
    esac
    return 0
}

_doubletake()
{
    # Populated by _init_completion through Bash's dynamic scope.
    # shellcheck disable=SC2034
    local cur prev words cword
    _init_completion -n = || return

    if ((cword == 1)) && [[ $cur != -* ]]; then
        _doubletake_complete_words 'ctl remote'
        return
    fi
    if [[ ${words[1]} == ctl ]]; then
        words=("${words[@]:1}")
        ((cword--))
        _doubletake_ctl
        return
    fi
    if [[ ${words[1]} == remote ]]; then
        _doubletake_remote
        return
    fi

    local assigned=false option='' i
    for ((i = 1; i < cword; i++)); do
        case ${words[i]} in
            --) return ;;
            -audio-source|--audio-source|-bitrate|--bitrate|-code|--code|\
            -cred-backend|--cred-backend|-creds|--creds|-device-id|--device-id|\
            -fairplay-version|--fairplay-version|-fps|--fps|-hwaccel|--hwaccel|-port|--port|-port-range|--port-range|\
            -play-url|--play-url|-play-start|--play-start|-play-rate|--play-rate|\
            -resolution|--resolution|-s|--s|-socket|--socket|-target|--target|\
            -target-latency-ms|--target-latency-ms|-video-codec|--video-codec|\
            -video-source|--video-source|-x11-window-id|--x11-window-id|-x11-window-name|--x11-window-name)
                if ((i + 1 == cword)); then option=${words[i]}; else ((i++)); fi
                ;;
            -*) ;;
            *) return ;;
        esac
    done
    if [[ -z $option && $cur == -*=* ]]; then
        option=${cur%%=*}
        cur=${cur#*=}
        assigned=true
    fi
    option=${option#-}
    option=${option#-}
    _doubletake_complete_value && return
    if [[ $assigned == true ]]; then return; fi

    _doubletake_complete_flags \
        -audio-source -bitrate -code -cred-backend -creds -daemonize -debug \
        -device-id -fairplay-version -fps -h -help -hwaccel -no-audio -no-video -no-cursor -pair -port \
        -play-url -play-start -play-rate -port-range -resolution -s -socket -target -target-latency-ms -test \
        -version -video-codec -video-source -x11-window-id -x11-window-name
}

_doubletake_remote()
{
    local i option='' options_done=false assigned=false
    for ((i = 2; i < cword; i++)); do
        if [[ $options_done == true && ${words[i]} != swipe ]]; then return; fi
        case ${words[i]} in
            --) options_done=true ;;
            -target|--target|-port|--port|-companion-port|--companion-port|-device-id|--device-id|-creds|--creds|-cred-backend|--cred-backend)
                if ((i + 1 == cword)); then option=${words[i]}; else ((i++)); fi
                ;;
            swipe)
                if ((i + 1 == cword)); then _doubletake_complete_words 'up down left right'; fi
                return
                ;;
            -*) ;;
            *) return ;;
        esac
    done
    if [[ $options_done == false && -z $option && $cur == -*=* ]]; then
        option=${cur%%=*}
        cur=${cur#*=}
        assigned=true
    fi
    option=${option#-}
    option=${option#-}
    case $option in
        target|port|companion-port|device-id|creds|cred-backend) _doubletake_complete_value && return ;;
    esac
    if [[ $assigned == true ]]; then return; fi
    if [[ $options_done == false && $cur == -* ]]; then
        _doubletake_complete_flags -target -port -companion-port -device-id -creds -cred-backend -h -help
    else
        _doubletake_complete_words 'pair play pause play-pause stop next previous next-chapter previous-chapter shuffle repeat skip-forward skip-back seek rate volume-up volume-down up down left right select back home pair-companion wake sleep power-status swipe tap type apps launch'
    fi
}

_doubletake_ctl()
{
    # Go's flag parser stops at the first command. A socket option consumes
    # one argument, including paths which happen to look like command names.
    local i options_done=false option='' assigned=false
    for ((i = 1; i < cword; i++)); do
        if [[ $options_done == true ]]; then
            if [[ ${words[i]} == play ]] && ((i + 1 == cword)); then _filedir; fi
            return
        fi
        case ${words[i]} in
            --) options_done=true ;;
            -socket|--socket)
                if ((i + 1 == cword)); then option=${words[i]}; else ((i++)); fi
                ;;
            -*) ;;
            *)
                if [[ ${words[i]} == play ]] && ((i + 1 == cword)); then _filedir; fi
                return
                ;;
        esac
    done

    if [[ $options_done == false && -z $option && $cur == -*=* ]]; then
        option=${cur%%=*}
        cur=${cur#*=}
        assigned=true
    fi
    option=${option#-}
    option=${option#-}
    case $option in
        socket|version) _doubletake_complete_value && return ;;
    esac
    if [[ $assigned == true ]]; then return; fi

    if [[ $options_done == false && $cur == -* ]]; then
        _doubletake_complete_flags -socket -version -help -h
    else
        _doubletake_complete_words 'status discover devices connect play pin disconnect mute unmute volume'
    fi
}

complete -F _doubletake doubletake
