// Get files that are no longer claimed

db['CoreTopologie/filehostingFuuids'].find({"unclaim_check": {"$exists": 1}})

db['CoreTopologie/filehostingFuuids'].countDocuments({"last_claim_date": {"$lt": ISODate("2026-11-09T10:00:00.000Z")}})

