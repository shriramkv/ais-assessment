"""Keep the fixed stack running for manual testing."""
import time

from .stack import Stack

if __name__ == "__main__":
    with Stack(vulnerable=False, base_port=8100) as stack:
        print(f"Authorization server {stack.as_url}\nPlanner agent        {stack.planner_url}\n"
              f"SaaS CRM API         {stack.crm_url}\nCtrl+C to stop", flush=True)
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            pass
