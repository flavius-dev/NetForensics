-- The protocol layers TShark saw in each frame, e.g. "eth:ethertype:ip:tcp:http".
ALTER TABLE packets ADD COLUMN protocols TEXT;
