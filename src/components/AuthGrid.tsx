import type {TotpEntry} from "../api/totp"
import { AuthCard } from "./AuthCard"

export function AuthGrid({codes}: {codes: TotpEntry[]}) {
	return (
		
		<div className="grid grid-cols-[repeat(auto-fill,minmax(400px,1fr))] gap-4 p-4">
			{codes.map(code => (
				<div key={code.id}>{<AuthCard entry={code}/>}</div>
			))}
		</div>
	);
}
