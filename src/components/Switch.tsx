type SwitchProps = {
  id?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  ariaLabel?: string;
};

export function Switch({ id, checked, onChange, disabled = false, ariaLabel }: SwitchProps) {
  return (
    <button
      id={id}
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={ariaLabel}
      disabled={disabled}
      className={`switch-control${checked ? " checked" : ""}`}
      onClick={() => !disabled && onChange(!checked)}
    >
      <span className="switch-thumb" aria-hidden="true" />
    </button>
  );
}

type SettingSwitchRowProps = {
  id?: string;
  title: string;
  description?: string;
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
};

export function SettingSwitchRow({
  id,
  title,
  description,
  checked,
  onChange,
  disabled = false,
}: SettingSwitchRowProps) {
  return (
    <div className="setting-row">
      <div className="setting-row-copy">
        <label htmlFor={id} className="setting-row-title" style={{ cursor: disabled ? "default" : "pointer" }}>
          {title}
        </label>
        {description && <span className="setting-row-desc">{description}</span>}
      </div>
      <Switch id={id} checked={checked} onChange={onChange} disabled={disabled} ariaLabel={title} />
    </div>
  );
}
