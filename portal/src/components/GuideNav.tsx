import { NavLink } from 'react-router-dom';

export function GuideNav() {
  return (
    <nav aria-label="Guides" className="mb-6 flex flex-wrap gap-2">
      {['runbooks', 'workflows'].map(page => (
        <NavLink key={page} to={'/' + page}
          className="rounded-sm border border-line-strong px-3 py-2 hover:bg-hover aria-[current=page]:border-blue aria-[current=page]:bg-blue-soft">
          {page === 'runbooks' ? 'Runbooks' : 'Diagnostic workflows'}
        </NavLink>
      ))}
    </nav>
  );
}
