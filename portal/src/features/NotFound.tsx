import { Link } from 'react-router-dom';

export function NotFound({ what = 'This page does not exist.' }: { what?: string }) {
  return (
    <div className="mx-auto max-w-[1280px] px-6 py-16">
      <div className="ah-eyebrow mb-2">Not found</div>
      <p className="text-[15px] text-fg">{what}</p>
      <Link to="/tools" className="mt-3 inline-block text-[13px] text-blue-text hover:underline">Open the Tool Index</Link>
    </div>
  );
}
