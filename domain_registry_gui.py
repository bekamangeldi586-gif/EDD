from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Set, Optional
from enum import Enum
import json
import tkinter as tk
from tkinter import ttk, messagebox, scrolledtext
import threading
import os


class EventType(Enum):
    DOMAIN_REGISTERED = "DOMAIN_REGISTERED"
    DOMAIN_DNS_UPDATED = "DOMAIN_DNS_UPDATED"
    DOMAIN_DELETED = "DOMAIN_DELETED"


@dataclass
class DomainEvent:
    event_type: EventType
    domain_name: str
    email: str
    dns_servers: List[str]
    timestamp: datetime = field(default_factory=datetime.now)
    details: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            'event_type': self.event_type.value,
            'domain_name': self.domain_name,
            'email': self.email,
            'dns_servers': self.dns_servers,
            'timestamp': self.timestamp.isoformat(),
            'details': self.details
        }


@dataclass
class Domain:
    name: str
    email: str
    dns_servers: List[str] = field(default_factory=list)
    created_at: datetime = field(default_factory=datetime.now)

    def __repr__(self) -> str:
        return f"Domain(name={self.name}, email={self.email}, dns={self.dns_servers})"


class DomainObserver(ABC):

    @abstractmethod
    def update(self, event: DomainEvent) -> None:
        pass

    def get_name(self) -> str:
        return self.__class__.__name__


class DomainRegistry:

    def __init__(self):
        self._domains: dict[str, Domain] = {}
        self._observers: List[DomainObserver] = []
        self._event_filters: dict[DomainObserver, Set[EventType]] = {}

    def subscribe(self, observer: DomainObserver, event_types: Optional[List[EventType]] = None) -> None:
        if observer not in self._observers:
            self._observers.append(observer)
        
        if event_types is None:
            self._event_filters[observer] = set(EventType)
        else:
            self._event_filters[observer] = set(event_types)

    def unsubscribe(self, observer: DomainObserver) -> None:
        if observer in self._observers:
            self._observers.remove(observer)
            del self._event_filters[observer]

    def _notify_observers(self, event: DomainEvent) -> None:
        for observer in self._observers:
            if event.event_type in self._event_filters.get(observer, set(EventType)):
                try:
                    observer.update(event)
                except Exception as e:
                    print(f"⚠️ Ошибка в {observer.get_name()}: {e}")

    def register(self, domain_name: str, email: str, dns_servers: List[str] = None) -> Domain:
        if dns_servers is None:
            dns_servers = []
        
        if domain_name in self._domains:
            raise ValueError(f"Домен {domain_name} уже зарегистрирован")
        
        domain = Domain(name=domain_name, email=email, dns_servers=dns_servers)
        self._domains[domain_name] = domain
        
        event = DomainEvent(
            event_type=EventType.DOMAIN_REGISTERED,
            domain_name=domain_name,
            email=email,
            dns_servers=dns_servers
        )
        self._notify_observers(event)
        
        return domain

    def update_dns(self, domain_name: str, new_dns_servers: List[str]) -> Domain:
        if domain_name not in self._domains:
            raise ValueError(f"Домен {domain_name} не найден")
        
        domain = self._domains[domain_name]
        old_dns = domain.dns_servers.copy()
        domain.dns_servers = new_dns_servers
        
        event = DomainEvent(
            event_type=EventType.DOMAIN_DNS_UPDATED,
            domain_name=domain_name,
            email=domain.email,
            dns_servers=new_dns_servers,
            details={'old_dns': old_dns, 'new_dns': new_dns_servers}
        )
        self._notify_observers(event)
        
        return domain

    def delete(self, domain_name: str) -> None:
        if domain_name not in self._domains:
            raise ValueError(f"Домен {domain_name} не найден")
        
        domain = self._domains.pop(domain_name)
        
        event = DomainEvent(
            event_type=EventType.DOMAIN_DELETED,
            domain_name=domain_name,
            email=domain.email,
            dns_servers=domain.dns_servers
        )
        self._notify_observers(event)

    def get_domain(self, domain_name: str) -> Optional[Domain]:
        return self._domains.get(domain_name)

    def list_domains(self) -> List[Domain]:
        return list(self._domains.values())


class WhoisService(DomainObserver):

    def update(self, event: DomainEvent) -> None:
        print(f"📋 [WHOIS] Обновление записи для {event.domain_name}")
        if event.event_type == EventType.DOMAIN_REGISTERED:
            print(f"   ✓ Домен зарегистрирован: {event.domain_name}")
            print(f"   Владелец: {event.email}")
            print(f"   DNS-серверы: {', '.join(event.dns_servers) if event.dns_servers else 'Не указаны'}")
        elif event.event_type == EventType.DOMAIN_DNS_UPDATED:
            print(f"   ✓ DNS обновлены: {', '.join(event.dns_servers)}")
        elif event.event_type == EventType.DOMAIN_DELETED:
            print(f"   ✗ Запись удалена из WHOIS")


class BillingService(DomainObserver):

    def update(self, event: DomainEvent) -> None:
        if event.event_type == EventType.DOMAIN_REGISTERED:
            print(f"💰 [BILLING] Выставлен счет владельцу {event.email}")
            print(f"   Домен: {event.domain_name}")
            print(f"   Сумма: $12.99 за год")


class SecurityAudit(DomainObserver):

    def __init__(self, log_file: str = "audit.log"):
        self.log_file = log_file

    def update(self, event: DomainEvent) -> None:
        log_entry = {
            'timestamp': event.timestamp.isoformat(),
            'action': event.event_type.value,
            'domain': event.domain_name,
            'user_email': event.email,
            'details': event.details
        }
        
        print(f"🔒 [AUDIT] {event.event_type.value} - {event.domain_name} ({event.email})")
        
        try:
            with open(self.log_file, 'a', encoding='utf-8') as f:
                f.write(json.dumps(log_entry, ensure_ascii=False) + '\n')
        except Exception as e:
            print(f"   ⚠️ Ошибка записи в лог: {e}")


class BackorderService(DomainObserver):

    def __init__(self):
        self.backorders = {
            'google.kz': ['user1@example.com', 'user2@example.com'],
            'amazon.kz': ['user3@example.com'],
        }

    def update(self, event: DomainEvent) -> None:
        if event.event_type == EventType.DOMAIN_DELETED:
            if event.domain_name in self.backorders:
                print(f"🎯 [BACKORDER] Домен {event.domain_name} удален!")
                for user_email in self.backorders[event.domain_name]:
                    print(f"   📧 Уведомление отправлено {user_email}")
                    print(f"   Домен {event.domain_name} доступен для регистрации!")


class LogViewer:

    @staticmethod
    def read_logs(log_file: str = "audit.log") -> str:
        if not os.path.exists(log_file):
            return "Логи еще не создавались"
        
        try:
            with open(log_file, 'r', encoding='utf-8') as f:
                logs = f.readlines()
            
            formatted = "=== AUDIT LOG ===\n\n"
            for i, log_line in enumerate(logs, 1):
                try:
                    log_data = json.loads(log_line)
                    formatted += f"{i}. [{log_data.get('timestamp', 'N/A')}]\n"
                    formatted += f"   Действие: {log_data.get('action', 'N/A')}\n"
                    formatted += f"   Домен: {log_data.get('domain', 'N/A')}\n"
                    formatted += f"   Email: {log_data.get('user_email', 'N/A')}\n"
                    if log_data.get('details'):
                        formatted += f"   Детали: {log_data['details']}\n"
                    formatted += "\n"
                except:
                    formatted += f"{i}. {log_line}\n\n"
            
            return formatted
        except Exception as e:
            return f"Ошибка чтения логов: {e}"


class DomainRegistryGUI:

    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("🌐 Система управления доменами")
        self.root.geometry("900x700")
        self.root.resizable(True, True)
        
        self.registry = DomainRegistry()
        self.whois = WhoisService()
        self.billing = BillingService()
        self.audit = SecurityAudit("audit.log")
        self.backorder = BackorderService()
        
        self.registry.subscribe(self.whois)
        self.registry.subscribe(self.billing, [EventType.DOMAIN_REGISTERED])
        self.registry.subscribe(self.audit)
        self.registry.subscribe(self.backorder, [EventType.DOMAIN_DELETED])
        
        self.event_log = []
        
        self._create_widgets()
        
        self._redirect_output()

    def _create_widgets(self) -> None:
        
        register_frame = ttk.LabelFrame(self.root, text="📝 Регистрация домена", padding=10)
        register_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(register_frame, text="Домен:").grid(row=0, column=0, sticky=tk.W)
        self.domain_entry = ttk.Entry(register_frame, width=30)
        self.domain_entry.grid(row=0, column=1, padx=5)
        self.domain_entry.insert(0, "example.kz")
        
        ttk.Label(register_frame, text="Email владельца:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.email_entry = ttk.Entry(register_frame, width=30)
        self.email_entry.grid(row=1, column=1, padx=5)
        self.email_entry.insert(0, "owner@example.com")
        
        ttk.Label(register_frame, text="DNS серверы:").grid(row=2, column=0, sticky=tk.W, pady=5)
        self.dns_entry = ttk.Entry(register_frame, width=30)
        self.dns_entry.grid(row=2, column=1, padx=5)
        self.dns_entry.insert(0, "8.8.8.8, 8.8.4.4")
        
        register_btn = ttk.Button(register_frame, text="✓ Зарегистрировать", 
                                 command=self._register_domain)
        register_btn.grid(row=3, column=1, sticky=tk.W, pady=10)
        
        manage_frame = ttk.LabelFrame(self.root, text="⚙️ Управление доменом", padding=10)
        manage_frame.pack(fill=tk.X, padx=10, pady=5)
        
        ttk.Label(manage_frame, text="Имя домена:").grid(row=0, column=0, sticky=tk.W)
        self.manage_domain_entry = ttk.Entry(manage_frame, width=30)
        self.manage_domain_entry.grid(row=0, column=1, padx=5)
        
        ttk.Label(manage_frame, text="Новые DNS:").grid(row=1, column=0, sticky=tk.W, pady=5)
        self.new_dns_entry = ttk.Entry(manage_frame, width=30)
        self.new_dns_entry.grid(row=1, column=1, padx=5)
        self.new_dns_entry.insert(0, "1.1.1.1, 1.0.0.1")
        
        button_frame = ttk.Frame(manage_frame)
        button_frame.grid(row=2, column=0, columnspan=2, sticky=tk.W, pady=10)
        
        ttk.Button(button_frame, text="🔄 Обновить DNS", 
                  command=self._update_dns).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="🗑️ Удалить домен", 
                  command=self._delete_domain).pack(side=tk.LEFT, padx=5)
        
        output_frame = ttk.LabelFrame(self.root, text="📊 События системы", padding=5)
        output_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=5)
        
        self.output_text = scrolledtext.ScrolledText(output_frame, height=15, width=100)
        self.output_text.pack(fill=tk.BOTH, expand=True)
        
        self.output_text.tag_config("whois", foreground="blue")
        self.output_text.tag_config("billing", foreground="green")
        self.output_text.tag_config("audit", foreground="purple")
        self.output_text.tag_config("backorder", foreground="darkred")
        self.output_text.tag_config("error", foreground="red")
        self.output_text.tag_config("info", foreground="black")
        
        button_frame = ttk.Frame(self.root)
        button_frame.pack(fill=tk.X, padx=10, pady=10)
        
        ttk.Button(button_frame, text="📋 Список доменов", 
                  command=self._show_domains).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="🔒 Показать логи", 
                  command=self._show_logs).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="🗑️ Очистить вывод", 
                  command=self._clear_output).pack(side=tk.LEFT, padx=5)
        ttk.Button(button_frame, text="❌ Выход", 
                  command=self.root.quit).pack(side=tk.RIGHT, padx=5)

    def _log_output(self, message: str, tag: str = "info") -> None:
        self.output_text.config(state=tk.NORMAL)
        self.output_text.insert(tk.END, message + "\n", tag)
        self.output_text.see(tk.END)
        self.output_text.config(state=tk.DISABLED)
        self.root.update()

    def _redirect_output(self) -> None:
        import sys
        from io import StringIO
        
        class TextRedirector:
            def __init__(self, gui):
                self.gui = gui
                self.buffer = ""
            
            def write(self, text):
                if text:
                    self.buffer += text
                    if '\n' in text:
                        parts = self.buffer.split('\n')
                        for part in parts[:-1]:
                            self._process_line(part)
                        self.buffer = parts[-1]
            
            def _process_line(self, line):
                if not line:
                    return
                
                if "WHOIS" in line:
                    tag = "whois"
                elif "BILLING" in line:
                    tag = "billing"
                elif "AUDIT" in line:
                    tag = "audit"
                elif "BACKORDER" in line:
                    tag = "backorder"
                elif "⚠️" in line or "Ошибка" in line:
                    tag = "error"
                else:
                    tag = "info"
                
                self.gui._log_output(line, tag)
            
            def flush(self):
                pass
        
        sys.stdout = TextRedirector(self)

    def _register_domain(self) -> None:
        try:
            domain = self.domain_entry.get().strip()
            email = self.email_entry.get().strip()
            dns_str = self.dns_entry.get().strip()
            
            if not domain or not email:
                messagebox.showerror("Ошибка", "Заполните все обязательные поля")
                return
            
            dns_servers = [d.strip() for d in dns_str.split(',') if d.strip()]
            
            self._log_output(f"\n{'='*60}", "info")
            self._log_output(f"📌 РЕГИСТРАЦИЯ ДОМЕНА: {domain}", "info")
            self._log_output(f"{'='*60}", "info")
            
            self.registry.register(domain, email, dns_servers)
            
            messagebox.showinfo("Успех", f"Домен {domain} успешно зарегистрирован")
            
        except ValueError as e:
            self._log_output(f"\n❌ Ошибка: {e}", "error")
            messagebox.showerror("Ошибка", str(e))
        except Exception as e:
            self._log_output(f"\n❌ Неожиданная ошибка: {e}", "error")
            messagebox.showerror("Ошибка", f"Неожиданная ошибка: {e}")

    def _update_dns(self) -> None:
        try:
            domain = self.manage_domain_entry.get().strip()
            dns_str = self.new_dns_entry.get().strip()
            
            if not domain or not dns_str:
                messagebox.showerror("Ошибка", "Заполните все поля")
                return
            
            dns_servers = [d.strip() for d in dns_str.split(',') if d.strip()]
            
            self._log_output(f"\n{'='*60}", "info")
            self._log_output(f"🔄 ОБНОВЛЕНИЕ DNS: {domain}", "info")
            self._log_output(f"{'='*60}", "info")
            
            self.registry.update_dns(domain, dns_servers)
            
            messagebox.showinfo("Успех", f"DNS для {domain} обновлены")
            
        except ValueError as e:
            self._log_output(f"\n❌ Ошибка: {e}", "error")
            messagebox.showerror("Ошибка", str(e))

    def _delete_domain(self) -> None:
        try:
            domain = self.manage_domain_entry.get().strip()
            
            if not domain:
                messagebox.showerror("Ошибка", "Укажите имя домена")
                return
            
            if messagebox.askyesno("Подтверждение", f"Вы уверены, что хотите удалить {domain}?"):
                self._log_output(f"\n{'='*60}", "info")
                self._log_output(f"🗑️ УДАЛЕНИЕ ДОМЕНА: {domain}", "info")
                self._log_output(f"{'='*60}", "info")
                
                self.registry.delete(domain)
                
                messagebox.showinfo("Успех", f"Домен {domain} удален")
                
        except ValueError as e:
            self._log_output(f"\n❌ Ошибка: {e}", "error")
            messagebox.showerror("Ошибка", str(e))

    def _show_domains(self) -> None:
        domains = self.registry.list_domains()
        
        self._log_output(f"\n{'='*60}", "info")
        self._log_output("📋 СПИСОК ВСЕХ ДОМЕНОВ", "info")
        self._log_output(f"{'='*60}", "info")
        
        if not domains:
            self._log_output("Нет зарегистрированных доменов", "info")
        else:
            for i, domain in enumerate(domains, 1):
                self._log_output(f"\n{i}. {domain.name}", "info")
                self._log_output(f"   Email: {domain.email}", "info")
                self._log_output(f"   DNS: {', '.join(domain.dns_servers) if domain.dns_servers else 'Не указаны'}", "info")
                self._log_output(f"   Создан: {domain.created_at.strftime('%Y-%m-%d %H:%M:%S')}", "info")

    def _show_logs(self) -> None:
        self._log_output(f"\n{'='*60}", "info")
        logs = LogViewer.read_logs("audit.log")
        for line in logs.split('\n'):
            if line:
                tag = "audit" if "Действие" in line or "timestamp" in line else "info"
                self._log_output(line, tag)

    def _clear_output(self) -> None:
        self.output_text.config(state=tk.NORMAL)
        self.output_text.delete(1.0, tk.END)
        self.output_text.config(state=tk.DISABLED)


def main():
    root = tk.Tk()
    app = DomainRegistryGUI(root)
    
    print("\n" + "="*60)
    print("🚀 СИСТЕМА УПРАВЛЕНИЯ ДОМЕНАМИ ЗАПУЩЕНА")
    print("="*60)
    print("\n📝 Используйте интерфейс для управления доменами:")
    print("   1. Регистрируйте новые домены")
    print("   2. Обновляйте DNS-серверы")
    print("   3. Удаляйте домены")
    print("   4. Просматривайте историю действий")
    print("\n" + "="*60 + "\n")
    
    root.mainloop()


if __name__ == "__main__":
    main()
