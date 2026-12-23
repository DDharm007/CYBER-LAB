import { create } from 'zustand';

export type ToastVariant = 'info' | 'success' | 'warning' | 'critical';

export interface ToastItem {
  id: string;
  title: string;
  description?: string;
  variant: ToastVariant;
  durationMs: number;
}

interface ToastState {
  toasts: ToastItem[];
  push: (toast: Omit<ToastItem, 'id' | 'durationMs'> & { durationMs?: number }) => string;
  dismiss: (id: string) => void;
  clear: () => void;
}

let counter = 0;

export const useToastStore = create<ToastState>((set) => ({
  toasts: [],
  push: (toast) => {
    counter += 1;
    const id = `toast-${Date.now()}-${counter}`;
    const item: ToastItem = {
      id,
      title: toast.title,
      description: toast.description,
      variant: toast.variant,
      durationMs: toast.durationMs ?? 4500,
    };
    set((state) => ({ toasts: [...state.toasts.slice(-4), item] }));
    if (item.durationMs > 0) {
      window.setTimeout(() => {
        set((state) => ({ toasts: state.toasts.filter((t) => t.id !== id) }));
      }, item.durationMs);
    }
    return id;
  },
  dismiss: (id) => set((state) => ({ toasts: state.toasts.filter((t) => t.id !== id) })),
  clear: () => set({ toasts: [] }),
}));

export const toast = {
  info: (title: string, description?: string) =>
    useToastStore.getState().push({ title, description, variant: 'info' }),
  success: (title: string, description?: string) =>
    useToastStore.getState().push({ title, description, variant: 'success' }),
  warning: (title: string, description?: string) =>
    useToastStore.getState().push({ title, description, variant: 'warning' }),
  critical: (title: string, description?: string) =>
    useToastStore.getState().push({ title, description, variant: 'critical' }),
};
