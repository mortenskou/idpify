import type * as React from 'react';

export type IconName = 'home' | 'users' | 'settings' | 'chart' | 'file' | 'search' | 'plus' | 'minus' | 'check' | 'x' | 'chevronDown' | 'chevronUp' | 'chevronLeft' | 'chevronRight' | 'info' | 'alert' | 'checkCircle' | 'xCircle' | 'more' | 'trash' | 'edit' | 'inbox' | 'logout' | 'bell' | 'download' | 'filter' | 'sort';
export type Tone = 'neutral' | 'brand' | 'success' | 'warning' | 'danger' | 'info';

/** 24px outline icon, 1.75 stroke, currentColor. */
export interface IconProps { name: IconName; size?: number; label?: string; className?: string }
export declare function Icon(props: IconProps): React.ReactElement;

export interface ButtonProps extends Omit<React.ButtonHTMLAttributes<HTMLButtonElement>, 'children'> {
  /** primary: one per view · secondary (default) · ghost · danger: final destructive confirm only */
  variant?: 'primary' | 'secondary' | 'ghost' | 'danger';
  size?: 'sm' | 'md' | 'lg';
  icon?: IconName;
  iconRight?: IconName;
  loading?: boolean;
  /** Omit for an icon-only button (then aria-label is required). */
  children?: React.ReactNode;
}
export declare function Button(props: ButtonProps): React.ReactElement;

export interface BadgeProps { tone?: Tone; dot?: boolean; children?: React.ReactNode; className?: string }
export declare function Badge(props: BadgeProps): React.ReactElement;

export interface AlertProps { tone?: 'info' | 'success' | 'warning' | 'danger'; title?: React.ReactNode; children?: React.ReactNode; action?: React.ReactNode; onClose?: () => void; className?: string }
export declare function Alert(props: AlertProps): React.ReactElement;

export interface TextFieldProps extends React.InputHTMLAttributes<HTMLInputElement> { label?: React.ReactNode; hint?: React.ReactNode; error?: React.ReactNode; icon?: IconName }
export declare function TextField(props: TextFieldProps): React.ReactElement;

export interface SelectOption { value: string; label: string; disabled?: boolean }
export interface SelectProps extends React.SelectHTMLAttributes<HTMLSelectElement> { label?: React.ReactNode; hint?: React.ReactNode; error?: React.ReactNode; options: SelectOption[]; placeholder?: string }
export declare function Select(props: SelectProps): React.ReactElement;

export interface CheckboxProps extends React.InputHTMLAttributes<HTMLInputElement> { label?: React.ReactNode; description?: React.ReactNode; indeterminate?: boolean }
export declare function Checkbox(props: CheckboxProps): React.ReactElement;

export interface SwitchProps { label?: React.ReactNode; checked?: boolean; defaultChecked?: boolean; onChange?: (checked: boolean) => void; disabled?: boolean; 'aria-label'?: string; className?: string }
export declare function Switch(props: SwitchProps): React.ReactElement;

export interface CardProps { title?: React.ReactNode; description?: React.ReactNode; actions?: React.ReactNode; footer?: React.ReactNode; flush?: boolean; children?: React.ReactNode; className?: string }
export declare function Card(props: CardProps): React.ReactElement;

export interface StatCardProps { label: React.ReactNode; value: React.ReactNode; delta?: React.ReactNode; trend?: 'up' | 'down' | 'flat'; /** Defaults to trend === 'up'. */ good?: boolean; hint?: React.ReactNode; icon?: IconName; className?: string }
export declare function StatCard(props: StatCardProps): React.ReactElement;

export interface TableColumn<R> { key: string; header: React.ReactNode; sortable?: boolean; align?: 'left' | 'center' | 'right'; width?: number | string; render?: (row: R) => React.ReactNode }
export interface TableSort { key: string; dir: 'asc' | 'desc' }
export interface TableProps<R = Record<string, unknown>> {
  columns: TableColumn<R>[]; rows: R[]; rowKey?: string; caption?: string;
  selectable?: boolean; selected?: Array<string | number>; onSelectionChange?: (keys: Array<string | number>) => void;
  sort?: TableSort | null; defaultSort?: TableSort | null; /** Pass to sort on the server; rows are then shown as given. */ onSortChange?: (sort: TableSort) => void;
  rowActions?: (row: R) => React.ReactNode; toolbar?: React.ReactNode; footer?: React.ReactNode; empty?: React.ReactNode; className?: string;
}
export declare function Table<R = Record<string, unknown>>(props: TableProps<R>): React.ReactElement;

export interface PaginationProps { pageCount: number; page?: number; defaultPage?: number; onChange?: (page: number) => void; total?: number; pageSize?: number; className?: string }
export declare function Pagination(props: PaginationProps): React.ReactElement;

export interface TabItem { id: string; label: React.ReactNode; count?: number }
export interface TabsProps { tabs: TabItem[]; value?: string; defaultValue?: string; onChange?: (id: string) => void; className?: string }
export declare function Tabs(props: TabsProps): React.ReactElement;

export interface PageHeaderProps { title: React.ReactNode; description?: React.ReactNode; breadcrumbs?: string[]; actions?: React.ReactNode; className?: string }
export declare function PageHeader(props: PageHeaderProps): React.ReactElement;

export interface SidebarItem { id: string; label: string; icon?: IconName; badge?: number | string }
export interface SidebarSection { label?: string; items: SidebarItem[] }
export interface SidebarProps { brand?: string; sections: SidebarSection[]; activeId?: string; defaultActiveId?: string; onSelect?: (id: string) => void; footer?: React.ReactNode; className?: string }
export declare function Sidebar(props: SidebarProps): React.ReactElement;

export interface ModalProps { open: boolean; title: React.ReactNode; description?: React.ReactNode; children?: React.ReactNode; footer?: React.ReactNode; onClose?: () => void; size?: 'sm' | 'md' | 'lg'; tone?: 'default' | 'danger'; /** Docs/previews only: render without a fixed overlay. */ inline?: boolean; className?: string }
export declare function Modal(props: ModalProps): React.ReactElement | null;

export interface EmptyStateProps { title: React.ReactNode; description?: React.ReactNode; icon?: IconName; action?: React.ReactNode; className?: string }
export declare function EmptyState(props: EmptyStateProps): React.ReactElement;

declare global {
  interface Window {
    ModernAdmin: {
      Button: typeof Button; Icon: typeof Icon & { names: IconName[] }; Badge: typeof Badge; Alert: typeof Alert;
      TextField: typeof TextField; Select: typeof Select; Checkbox: typeof Checkbox; Switch: typeof Switch;
      Card: typeof Card; StatCard: typeof StatCard; Table: typeof Table; Pagination: typeof Pagination;
      Tabs: typeof Tabs; PageHeader: typeof PageHeader; Sidebar: typeof Sidebar; Modal: typeof Modal; EmptyState: typeof EmptyState;
    };
  }
}
