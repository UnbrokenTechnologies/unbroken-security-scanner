-- Deliberately insecure Supabase SQL migration fixture
CREATE TABLE public.orders (
    id uuid PRIMARY KEY,
    user_id uuid,
    total numeric
);

CREATE TABLE public.invoices (
    id uuid PRIMARY KEY,
    user_id uuid,
    amount numeric
);
ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY;

CREATE POLICY "allow_all_invoices" ON public.invoices
    FOR ALL TO public
    USING (true)
    WITH CHECK (true);

CREATE OR REPLACE FUNCTION public.admin_reset()
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
AS $$
BEGIN
    NULL;
END;
$$;
