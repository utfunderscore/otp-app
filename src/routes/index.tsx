import { MagnifyingGlassIcon } from "@radix-ui/react-icons";
import { createFileRoute } from "@tanstack/react-router";
import { useEffect, useMemo, useRef, useState } from "react";
import type { TotpEntry } from "@/api/totp";
import { AuthGrid } from "@/components/AuthGrid";

export const Route = createFileRoute("/")({ component: App });

var cards: TotpEntry[] = [
	{
		id: 1,
		account: "test@example.net",
		issuer: "Github",
		key: "DBSJAVXWM55HZDTN",
	}
];

function App() {
	const [filter, setFilter] = useState<string>("");
	const filtered = useMemo(() => {
		if (filter.trim().length === 0) {
			return cards.sort((a, b) =>
				a.issuer.localeCompare(b.issuer, undefined, { sensitivity: "base" }),
			);
		}

		const f = filter.toLocaleLowerCase();
		return cards.filter((card) => card.issuer.toLocaleLowerCase().includes(f));
	}, [filter]);

	const inputRef = useRef<HTMLInputElement>(null);

	useEffect(() => {
		const handleKeyDown = () => {
			if (document.activeElement === document.body) {
				inputRef.current?.focus();
			}
		};

		window.addEventListener("keydown", handleKeyDown);

		return () => window.removeEventListener("keydown", handleKeyDown);
	}, []);

	return (
		<div>
			<div className="h-15 flex flex-row justify-center p-4 focus-within:border-blue-500">
				<div className="bg-zinc-800 border border-zinc-600 text-zinc-600 flex items-center p-2 rounded-md">
					<MagnifyingGlassIcon className="" />
					<input
						ref={inputRef}
						type="text"
						className="focus:outline-none focus:ring-0 focus:border-none focus:text-white focus:shadow-none pl-1"
						placeholder="Filter Codes"
						onChange={(e) => setFilter(e.target.value)}
					/>
				</div>
			</div>
			<AuthGrid codes={filtered} />
		</div>
	);
}
