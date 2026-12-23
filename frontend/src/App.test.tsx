import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { App } from './App';

describe('App baseline', () => {
  it('renders the CYBER//LAB platform heading', () => {
    render(<App />);
    expect(screen.getByText('CYBER//LAB')).toBeInTheDocument();
    expect(screen.getByText('Security Intelligence Platform')).toBeInTheDocument();
  });
});
