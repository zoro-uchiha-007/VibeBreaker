// Deliberately vulnerable React component (XSS)
export function BioCard({ bio }: { bio: string }) {
  return <div dangerouslySetInnerHTML={{ __html: bio }} />;
}
