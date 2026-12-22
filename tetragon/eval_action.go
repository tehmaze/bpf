package tetragon

import "fmt"

// run executes actions in order on v. It returns whether the event is still
// to be posted and the last action that ran, which is what Tetragon reports
// as the event's action. ret is set for matchReturnActions.
func (e *Evaluator) run(v *Verdict, actions []Action, ret bool) (post bool, last ActionName) {
	post = true

	for _, a := range actions {
		last = a.Name

		switch a.Name {
		case ActionPost:
			post = true

			if a.RateLimit != "" {
				v.Notes = append(v.Notes, fmt.Sprintf("Post rateLimit %s (%s) is not applied: offline evaluation sees each event on its own", a.RateLimit, scopeName(a.RateLimitScope)))
			}
			if a.ImaHash {
				v.Notes = append(v.Notes, "Post imaHash adds the IMA hash of the file; it is not computed offline")
			}
		case ActionNoPost:
			post = false
		case ActionSigkill:
			e.enforce(v, "Sigkill", func() {
				v.Killed = true
				v.Signal = 9
			})
		case ActionSignal:
			e.enforce(v, "Signal", func() {
				v.Signal = a.ArgSig
				if a.ArgSig == 9 {
					v.Killed = true
				}
			})
		case ActionOverride:
			if ret {
				v.Notes = append(v.Notes, "Override on a return probe is ignored by Tetragon")

				break
			}

			if v.Hook != nil && v.Hook.Kind == HookUSDT {
				v.Notes = append(v.Notes, "Override does nothing on a USDT probe; Tetragon only reports it")

				break
			}

			e.enforce(v, "Override", func() {
				v.Override = true
				v.Errno = a.ArgError
			})

			if v.Hook != nil && v.Hook.Kind == HookUprobe && (len(a.ArgRegs) > 0 || a.ArgNewSymbol != "" || a.ArgNewAddr != 0 || a.ArgNewOffset != 0) {
				v.Notes = append(v.Notes, "Override writes the registers the policy gives, so what the function returns is not argError and is not known here")
			}
		case ActionGetURL, ActionDNSLookup:
			v.Notes = append(v.Notes, fmt.Sprintf("%s is done by the Tetragon agent after the event; it is not performed offline", a.Name))
		case ActionNotifyEnforcer, ActionCleanupEnforcerNotification:
			v.Notes = append(v.Notes, fmt.Sprintf("%s hands over to an enforcer program; its effect cannot be decided offline", a.Name))
		case ActionSet:
			v.Notes = append(v.Notes, "Set writes into the arguments or registers of the probed function; it does not change matching and is not applied offline")
		case ActionTrackSock, ActionUntrackSock:
			v.Notes = append(v.Notes, fmt.Sprintf("%s changes the socket map and does not affect matching", a.Name))
		case ActionFollowFd, ActionUnfollowFd, ActionCopyFd:
			v.Notes = append(v.Notes, fmt.Sprintf("%s changes the file names Tetragon keeps for file descriptors, which is not evaluated; a later match on an fd argument can differ", a.Name))
		default:
			v.Notes = append(v.Notes, fmt.Sprintf("action %s has no offline effect", a.Name))
		}
	}

	return post, last
}

// enforce carries out an enforcement action unless the policy is in monitor
// mode.
func (e *Evaluator) enforce(v *Verdict, name string, do func()) {
	if e.monitor {
		v.Notes = append(v.Notes, fmt.Sprintf("monitor mode: %s is reported but not enforced", name))

		return
	}

	do()
}

func scopeName(s string) string {
	if s == "" {
		return "thread"
	}

	return s
}
