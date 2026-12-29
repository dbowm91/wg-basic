-- Migration 012: backfill interface product settings for legacy interfaces.
--
-- Migration 003 created interface_product_settings but only backfilled
-- client_product_settings. A database upgraded from v1/v2 could therefore
-- carry a managed interface with no product settings row, making the product
-- layer unable to expose or manage that server.
--
-- This repair is deterministic and advances no desired generation. The
-- advertised host defaults to the first present interface address with its
-- prefix stripped, or 127.0.0.1 when the interface has no present address.
-- The advertised port defaults to the interface's listen port, or 51820 when
-- unset. Existing product rows are never overwritten and re-running is a
-- no-op by construction.

INSERT INTO interface_product_settings (interface_id, advertised_host, advertised_port)
SELECT
    managed_interfaces.id,
    COALESCE(
        (
            SELECT CASE
                       WHEN instr(interface_addresses.address, '/') > 0
                       THEN substr(
                           interface_addresses.address,
                           1,
                           instr(interface_addresses.address, '/') - 1
                       )
                       ELSE interface_addresses.address
                   END
            FROM interface_addresses
            WHERE interface_addresses.interface_id = managed_interfaces.id
              AND interface_addresses.presence = 'present'
            ORDER BY interface_addresses.position
            LIMIT 1
        ),
        '127.0.0.1'
    ),
    COALESCE(managed_interfaces.listen_port, 51820)
FROM managed_interfaces
WHERE NOT EXISTS (
    SELECT 1
    FROM interface_product_settings
    WHERE interface_product_settings.interface_id = managed_interfaces.id
);
