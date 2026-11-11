// Get files that are no longer claimed

db['CoreTopologie/filehostingFuuids'].find({"unclaim_check": {"$exists": 1}});
db['CoreTopologie/filehostingFuuids'].countDocuments({"unclaim_check": {"$exists": 1}});
db['CoreTopologie/filehostingFuuids'].countDocuments({"unclaim_check": {"$lt": ISODate("2026-10-20T00:00:00.000Z")}});

db['CoreTopologie/filehostingFuuids'].countDocuments({"last_claim_date": {"$lt": ISODate("2026-11-09T10:00:00.000Z")}});

// Set unclaim directly from the filemanager collection source data

db['FileManager/versionsFichiers'].countDocuments({tuuids: []});
db['FileManager/versionsFichiers'].find({tuuids: []});
db['CoreTopologie/filehostingFuuids'].find({fuuid: 'zSEfXUCtwBDWJJ5DUqoN6gM9NEqtXVDXMis1o6BGCovu2CNyGi1WqUejeQfkt5aYdrKxPgE7gwXc4GUsnwhsGDUipfJQiY'});

db['FileManager/versionsFichiers'].aggregate([
    { $match: { tuuids: [] } },
    { $unwind: "$fuuids_reclames" },
    {
        $project: {
            _id: 0,
            fuuid: "$fuuids_reclames",
            unclaim_check: ISODate("2026-10-02T00:00:00.000Z")
        }
    },
    {
        $merge: {
            into: "CoreTopologie/filehostingFuuids",
            on: "fuuid",
            whenMatched: "merge",
            whenNotMatched: "discard"
        }
    }
]);
