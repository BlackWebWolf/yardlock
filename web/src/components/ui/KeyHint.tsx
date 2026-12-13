export function KeyHint({ keys }: { keys: string | string[] }) {
  return (
    <>
      {[keys].flat().map((k) => (
        <kbd key={k} className="kbd">
          {k}
        </kbd>
      ))}
    </>
  )
}
