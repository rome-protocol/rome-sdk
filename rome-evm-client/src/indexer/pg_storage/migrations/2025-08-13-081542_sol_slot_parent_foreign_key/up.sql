alter table public.sol_slot
    alter column parent_slot drop not null;

UPDATE sol_slot SET parent_slot = NULL WHERE slot_number = (SELECT MIN(slot_number) FROM sol_slot);

ALTER TABLE sol_slot
    ADD CONSTRAINT sol_slot_parent_slot_fkey
        FOREIGN KEY (parent_slot)
            REFERENCES sol_slot (slot_number);
