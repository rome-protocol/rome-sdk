CREATE TABLE evm_tx_sol_tx (
    evm_tx_hash VARCHAR(66) NOT NULL REFERENCES evm_tx(tx_hash),
    sol_signature TEXT NOT NULL,
    slot_number BIGINT NOT NULL REFERENCES sol_slot(slot_number),

    PRIMARY KEY (evm_tx_hash, sol_signature),
    UNIQUE (slot_number, sol_signature)
);
