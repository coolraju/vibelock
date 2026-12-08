// DEMO ONLY: deliberately insecure. The key below is fake.
import { createClient } from "@supabase/supabase-js";

// BAD: service_role key in browser code bypasses all row-level security
export const supabase = createClient(
  "https://demoproject.supabase.co",
  "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJpc3MiOiJzdXBhYmFzZSIsInJlZiI6ImRlbW9wcm9qZWN0Iiwicm9sZSI6InNlcnZpY2Vfcm9sZSIsIm5vdGUiOiJGQUtFLURFTU8tS0VZIn0.DEMOfakeSignatureNotRealDoNotUse123"
);
