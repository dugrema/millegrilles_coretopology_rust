// Get files that are no longer claimed

db['CoreTopologie/filehostingFuuids'].find({"unclaim_check": {"$exists": 1}});
db['CoreTopologie/filehostingFuuids'].countDocuments({"unclaim_check": {"$exists": 1}});
db['CoreTopologie/filehostingFuuids'].countDocuments({"unclaim_check": {"$lt": ISODate("2026-10-20T00:00:00.000Z")}});
db['CoreTopologie/filehostingFuuids'].countDocuments({"unclaim_check": {"$gt": ISODate("2026-10-20T00:00:00.000Z")}});

db['CoreTopologie/filehostingFuuids'].countDocuments({"last_claim_date": {"$lt": ISODate("2026-11-09T10:00:00.000Z")}});

// Set unclaim directly from the filemanager collection source data

db['FileManager/versionsFichiers'].countDocuments({tuuids: []});
db['FileManager/versionsFichiers'].find({tuuids: []}).projection({"fuuid": 1});
db['CoreTopologie/filehostingFuuids'].find({fuuid: 'zSEfXUAEHg1Xj1MzComgs44Zzp9JKrEt8nzSRgu7WtWL5iZsBtdVprJvyr1TKise2v3soT5fqMXcaGwTjMBSnEBzBA2irA'});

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

db['CoreTopologie/filehostingFuuids'].updateMany({unclaim_check: {"$exists": 1}}, {"$unset": {last_claim_date: 1}});
